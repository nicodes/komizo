use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn client(directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_komizo"));
    command
        .env_clear()
        .env("HOME", directory)
        .env("PATH", directory.join("bin"))
        .current_dir(directory.join("work"));
    command
}

#[test]
fn help_topics_and_version_aliases_do_not_run_commands() {
    let fixture = tempfile::tempdir().unwrap();
    let directory = fixture.path();
    let work = directory.join("work");
    let bin = directory.join("bin");
    fs::create_dir(&work).unwrap();
    fs::create_dir(&bin).unwrap();
    for name in ["ssh", "git", "gh"] {
        let fake = bin.join(name);
        fs::write(
            &fake,
            "#!/bin/sh\n: > \"$HOME/unexpected-process\"\nexit 99\n",
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let usage = |args: &[&str], expected: &str| {
        let output = client(directory).args(args).output().unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{args:?}: {output:?}"
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("Usage:"), "{args:?}: {stdout}");
        assert!(stdout.contains(expected), "{args:?}: {stdout}");
    };
    for args in [&[][..], &["--help"][..], &["-h"][..], &["help"][..]] {
        usage(args, "komizo help COMMAND [SUBCOMMAND]");
    }
    for (topic, expected) in [
        ("packet", "komizo packet plan MANIFEST OUTPUT"),
        ("packet plan", "komizo packet plan MANIFEST OUTPUT"),
        ("packet build", "komizo packet build MANIFEST OUTPUT"),
        ("packet verify", "komizo packet verify DIRECTORY SOURCE"),
        ("application", "komizo application validate FILE"),
        ("application validate", "komizo application validate FILE"),
        ("release", "komizo release render FILE"),
        ("release validate", "komizo release validate FILE"),
        (
            "release render",
            "komizo release render FILE --assets-root DIR",
        ),
        ("status", "komizo status --host HOST"),
        (
            "inspect",
            "[--operation OPERATION_ID --release RELEASE_DIGEST]",
        ),
        ("start", "komizo start --host HOST --application APP"),
        ("stop", "komizo stop --host HOST --application APP"),
        ("restart", "komizo restart --host HOST --application APP"),
        ("backup", "komizo backup --host HOST --application APP"),
        ("recover", "[--write-evidence FILE | --evidence FILE]"),
        (
            "logs",
            "komizo logs --host HOST --application APP --service SERVICE_OR_JOB",
        ),
        ("operations", "[--unresolved | --failed]"),
        ("operation", "komizo operation show OPERATION_ID"),
        (
            "operation show",
            "komizo operation show OPERATION_ID --host HOST",
        ),
        ("request", "komizo request --host HOST --file REQUEST.json"),
        ("capabilities", "komizo capabilities"),
        ("version", "komizo version"),
        ("help", "komizo help [COMMAND [SUBCOMMAND]]"),
    ] {
        let path: Vec<_> = topic.split_whitespace().collect();
        for flag in ["--help", "-h"] {
            let mut args = path.clone();
            args.push(flag);
            usage(&args, expected);
        }
        let mut args = vec!["help"];
        args.extend(path);
        usage(&args, expected);
    }

    let id = "1".repeat(32);
    let recover = [
        "recover",
        "--host",
        "test.example",
        "--application",
        "sample",
        "--operation",
        &id,
        "--write-evidence",
        "evidence.json",
    ];
    let plan = ["packet", "plan", "missing.toml", "output"];
    let build = ["packet", "build", "missing.toml", "output"];
    let validate = ["release", "validate", "missing.json"];
    let show = ["operation", "show", &id, "--host", "test.example"];
    for (args, expected) in [
        (&recover[..], "--write-evidence FILE"),
        (&plan[..], "komizo packet plan"),
        (&build[..], "komizo packet build"),
        (&validate[..], "komizo release validate"),
        (&show[..], "komizo operation show"),
        (
            &[
                "request",
                "--host",
                "test.example",
                "--file",
                "request.json",
            ][..],
            "komizo request",
        ),
    ] {
        for flag in ["--help", "-h"] {
            let mut help_args = args.to_vec();
            help_args.push(flag);
            usage(&help_args, expected);
        }
    }

    let version = client(directory).arg("version").output().unwrap();
    assert!(version.status.success() && version.stderr.is_empty());
    assert!(version.stdout.starts_with(b"komizo "));
    for alias in ["--version", "-V"] {
        let output = client(directory).arg(alias).output().unwrap();
        assert!(output.status.success() && output.stderr.is_empty());
        assert_eq!(output.stdout, version.stdout);
    }
    let capabilities = client(directory).arg("capabilities").output().unwrap();
    assert!(capabilities.status.success() && capabilities.stderr.is_empty());
    let capabilities: serde_json::Value = serde_json::from_slice(&capabilities.stdout).unwrap();
    assert_eq!(capabilities["kind"], "komizo.capabilities");
    assert_eq!(capabilities["commands"]["recover"], "effect");
    assert_eq!(capabilities["packet"]["plan"]["local_only"], true);

    for (args, expected) in [
        (&["help", "unknown"][..], "unknown help topic"),
        (&["release", "unknown", "--help"][..], "unknown help topic"),
        (&["-V", "extra"][..], "version takes no options"),
        (&["status", "--host"][..], "each owner option needs a value"),
        (
            &[
                "inspect",
                "--host",
                "test.example",
                "--application",
                "sample",
                "--operation",
                &id,
            ][..],
            "operation inspection needs its exact release digest",
        ),
    ] {
        let output = client(directory).args(args).output().unwrap();
        assert!(!output.status.success(), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{args:?}: {output:?}"
        );
    }
    assert!(
        !client(directory)
            .args(validate)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!directory.join("unexpected-process").exists());
    assert_eq!(work.read_dir().unwrap().count(), 0);

    fs::write(work.join("--help"), b"invalid JSON").unwrap();
    let output = client(directory)
        .args(["release", "validate", "./--help"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("release is not valid JSON"));
}
