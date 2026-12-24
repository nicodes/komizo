//! The program that is released contains no point where a test can stop it.
//! The marker below is part of the error that such a point returns.
const MARKER: &[u8] = b"KOMIZO-FAULT-INJECTION";

#[test]
fn a_program_without_the_feature_has_no_fault_points() {
    for path in [
        env!("CARGO_BIN_EXE_komizo"),
        env!("CARGO_BIN_EXE_komizo-box"),
    ] {
        let program = std::fs::read(path).unwrap();
        let found = program.windows(MARKER.len()).any(|window| window == MARKER);
        assert_eq!(
            found && path.ends_with("-box"),
            cfg!(feature = "fault-injection") && path.ends_with("-box"),
            "{path}"
        );
    }
}
