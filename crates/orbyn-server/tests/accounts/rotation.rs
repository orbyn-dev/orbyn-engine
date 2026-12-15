use super::*;
use orbyn_core::sqlx;

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn rotation_or_failed_device_validation_cannot_spend_a_recovery_code() {
    let _turn = TURN.lock().await;
    let server = server().await;
    let address = email();
    let laptop = DeviceKeys::generate().expect("keys");
    let password = Uuid::new_v4().to_string();
    let session = server
        .register(&address, password.as_bytes(), &laptop)
        .await;
    let account = uuid_of(&session["account_id"]);
    let (_, codes) = server.enable_totp(&session, &laptop).await;
    let phone = DeviceKeys::generate().expect("keys");
    let challenge = server
        .password_step(&address, password.as_bytes(), &phone)
        .await;
    let pool = server.db.pool();

    // Rotation wins the lock between password verification and MFA.
    sqlx::query("UPDATE accounts SET setup_version=2 WHERE id=$1")
        .bind(account)
        .execute(pool)
        .await
        .expect("advance");
    let rejected = server
        .second_factor(&challenge, None, Some(&codes[0]))
        .await;
    assert_eq!(rejected.1["code"], "login_failed");
    sqlx::query("UPDATE accounts SET setup_version=1 WHERE id=$1")
        .bind(account)
        .execute(pool)
        .await
        .expect("restore fixture");

    // Force a device-key conflict after validating the recovery code.
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id,account_id,name,platform,signing_key,agreement_key,state)
               VALUES ($1,$2,'conflict','linux',$3,$4,'pending')",
    )
    .bind(id)
    .bind(account)
    .bind(phone.public().signing.as_slice())
    .bind(laptop.public().agreement.as_slice())
    .execute(pool)
    .await
    .expect("conflicting device");
    let failed = server
        .second_factor(&challenge, None, Some(&codes[0]))
        .await;
    assert_eq!(failed.1["code"], "device_key_conflict");
    sqlx::query("DELETE FROM devices WHERE id=$1")
        .bind(id)
        .execute(pool)
        .await
        .expect("remove conflict");
    // Both failures must leave the same challenge and recovery code usable.
    assert_eq!(
        server
            .second_factor(&challenge, None, Some(&codes[0]))
            .await
            .0,
        StatusCode::OK
    );
}
