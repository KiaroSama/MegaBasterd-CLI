#![allow(clippy::unwrap_used)]

use megabasterd_cli::storage::{
    accounts::{Account, AccountData, Accounts},
    files::Store,
};

#[test]
fn exact_account_email_precedes_a_colliding_label_for_read_default_and_remove() {
    let base =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/account-alias-precedence");
    std::fs::create_dir_all(&base).unwrap();
    let scratch = private_tempfile::tempdir_in(base).unwrap();
    let path = scratch.path().join("private/accounts.json");
    // This well-shaped synthetic envelope only exercises selection; no real
    // credential, decryption, account session or network is needed.
    let mut envelope = b"MBV2\x0f\x08\x01".to_vec();
    envelope.extend_from_slice(&[0; 44]);
    let encoded = megabasterd_cli::crypto::wire::b64_url_encode(&envelope);
    let account = |email: &str, label: &str| Account {
        email: email.into(),
        enc_password: encoded.clone(),
        label: Some(label.into()),
        quota_total: None,
        quota_used: None,
        last_used_iso: None,
        notes: None,
    };
    let mut data = AccountData {
        accounts: vec![
            account("one@example.invalid", "TWO@example.invalid"),
            account("two@example.invalid", "second"),
        ],
        default_email: Some("two@example.invalid".into()),
    };
    let accounts = Accounts::new(&path);
    for _ in 0..2 {
        let locked = Store::new(&path).lock().unwrap();
        locked.save(&data).unwrap();
        drop(locked);
        let original = std::fs::read(&path).unwrap();
        assert_eq!(
            accounts.find(Some("TWO@example.invalid")).unwrap().email,
            "two@example.invalid"
        );
        assert_eq!(accounts.find(None).unwrap().email, "two@example.invalid");
        assert_eq!(
            accounts.find(Some("SECOND")).unwrap().email,
            "two@example.invalid"
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
        accounts.set_default("one@example.invalid").unwrap();
        accounts.set_default("TWO@example.invalid").unwrap();
        assert_eq!(
            accounts.list().unwrap().default_email.as_deref(),
            Some("two@example.invalid")
        );
        assert_eq!(
            accounts.remove("TWO@example.invalid").unwrap(),
            "two@example.invalid"
        );
        let remaining = accounts.list().unwrap();
        assert_eq!(remaining.accounts.len(), 1);
        assert_eq!(remaining.accounts[0].email, "one@example.invalid");
        assert_eq!(remaining.accounts[0].enc_password, encoded);
        assert_eq!(
            remaining.default_email.as_deref(),
            Some("one@example.invalid")
        );
        // With no matching email, the previously colliding string is again a
        // valid ordinary label for the remaining account.
        assert_eq!(
            accounts.find(Some("two@example.invalid")).unwrap().email,
            "one@example.invalid"
        );
        data.accounts.reverse();
    }
    data.default_email = None;
    let locked = Store::new(&path).lock().unwrap();
    locked.save(&data).unwrap();
    drop(locked);
    assert_eq!(
        accounts
            .resolve(None, Some("TWO@example.invalid"))
            .unwrap()
            .email,
        "two@example.invalid"
    );
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;
