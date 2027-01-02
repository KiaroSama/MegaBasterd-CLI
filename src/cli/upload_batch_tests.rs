use super::finish_batch;
use crate::error::{Error, Result};
use std::cell::Cell;

#[test]
fn first_recorded_uncertain_upload_result_outweighs_cancellation_and_other_errors() {
    for canceled in [false, true] {
        for errors in [
            vec![Error::AmbiguousMutation("first")],
            vec![Error::protocol("ordinary"), Error::AmbiguousMutation("first")],
            vec![
                Error::Canceled,
                Error::AmbiguousMutation("first"),
                Error::AmbiguousMutation("second"),
            ],
        ] {
            let closed = Cell::new(false);
            let result = finish_batch(
                errors,
                true,
                Ok(()),
                || {
                    closed.set(true);
                    Ok(false)
                },
                || canceled,
            );
            assert!(matches!(result, Err(Error::AmbiguousMutation("first"))));
            assert!(closed.get());
        }
    }
}

#[test]
fn recorded_uncertainty_survives_final_output_error_without_changing_ordinary_errors() {
    let run = |error: Error| {
        let closed = Cell::new(false);
        let result = finish_batch(
            vec![error],
            true,
            Err(Error::protocol("summary")),
            || {
                closed.set(true);
                Err(Error::protocol("close"))
            },
            || true,
        );
        (result, closed.get())
    };
    let (uncertain, closed) = run(Error::AmbiguousMutation("registration"));
    assert!(matches!(uncertain, Err(Error::AmbiguousMutation("registration"))));
    assert!(closed);
    let (ordinary, closed) = run(Error::Canceled);
    assert!(matches!(ordinary, Err(Error::Protocol(message)) if message == "summary"));
    assert!(!closed);
}

#[test]
fn ordinary_batch_outcome_and_close_priority_are_unchanged() -> Result<()> {
    assert!(matches!(
        finish_batch(
            vec![Error::protocol("worker")],
            true,
            Ok(()),
            || Err(Error::protocol("close")),
            || true,
        ),
        Err(Error::Canceled)
    ));
    assert!(matches!(
        finish_batch(
            vec![Error::Corrupt("saved".into()), Error::Canceled],
            true,
            Ok(()),
            || Err(Error::protocol("close")),
            || false,
        ),
        Err(Error::Corrupt(message)) if message == "saved"
    ));
    assert!(matches!(
        finish_batch(vec![], false, Ok(()), || Err(Error::protocol("close")), || false),
        Err(Error::Protocol(message)) if message == "close"
    ));
    assert_eq!(finish_batch(vec![], false, Ok(()), || Ok(true), || true)?, 0);
    assert_eq!(finish_batch(vec![], true, Ok(()), || Ok(false), || false)?, 1);
    Ok(())
}
