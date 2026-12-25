//! The programs of a release and their installation.

use super::*;
use crate::versions::sha256_hex;

fn entries(path: &Path) -> Vec<String> {
    let names =
        std::fs::read_dir(path).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<_> = names.collect();
    names.sort();
    names
}

fn problem(name: &str, data: &[u8]) -> String {
    wheel::read(name, data, Platform::Linux).err().unwrap_or_default()
}

#[test]
fn a_wheel_must_hold_the_programs_for_this_computer() {
    let good = wheel_bytes("1.2.3", &wheel::PROGRAMS);
    let arch = std::env::consts::ARCH;
    let name = |tag: &str| format!("akdbx-1.2.3-py3-none-{tag}.whl");
    for tag in [
        format!("manylinux_2_17_{arch}"),
        format!("manylinux2014_{arch}.manylinux_2_17_{arch}"),
        format!("linux_{arch}"),
    ] {
        assert_eq!(
            wheel::read(&name(&tag), &good, Platform::Linux).ok().map(|wheel| wheel.version),
            Some("1.2.3".into())
        );
    }
    for tag in ["any", "win_amd64", "macosx_11_0_arm64", "manylinux_2_17_riscv64", "musllinux_1_2_x86_64"] {
        assert!(problem(&name(tag), &good).starts_with("its name is not that of an akdbx wheel"), "{tag}");
    }
    let mac = if arch == "aarch64" { "arm64" } else { arch };
    assert!(wheel::read(&name(&format!("macosx_11_0_{mac}")), &good, Platform::Macos).is_ok());
    assert!(wheel::read(&name("macosx_12_0_universal2"), &good, Platform::Macos).is_ok());
    let own = name(&format!("manylinux_2_17_{arch}"));
    assert_eq!(problem(&own, b"synthetic"), "it is not a valid wheel");
    assert_eq!(problem(&own, &good[..good.len() - 30]), "it is not a valid wheel");
    let partial = wheel_bytes("1.2.3", &wheel::PROGRAMS[..2]);
    assert_eq!(
        problem(&own, &partial),
        "it has no usable program akdbx-1.2.3.data/scripts/akdbx-extension-host"
    );
    let archive = |files: &[(&str, &[u8])]| crate::zip::compressed(files.iter().copied()).unwrap();
    let metadata = "akdbx-1.2.3.dist-info/METADATA";
    assert_eq!(problem(&own, &archive(&[("x", b"")])), "it has no single METADATA file of akdbx");
    assert_eq!(problem(&own, &archive(&[(metadata, b"Name: akdbx\n")])), "its METADATA names no version");
    // A changed program does not match its checksum in the archive.
    let mut damaged = good.clone();
    let place = damaged.windows(7).position(|part| part == b"scripts").unwrap() + 20;
    damaged[place] ^= 0xff;
    assert_ne!(problem(&own, &damaged), "");
}

#[test]
fn the_release_wheel_must_match_the_release_sums() {
    let lab = Lab::linux();
    let vault = show(&lab.vault);
    let run = || lab.run_words(&[&TAILSCALE[..], &["--vault", &vault]].concat());
    let (name, data) = (wheel_name(crate::VERSION), wheel_bytes(crate::VERSION, &wheel::PROGRAMS));
    let publish = |sums: String, data: &[u8]| {
        let files =
            [("SHA256SUMS".to_owned(), sums.into_bytes()), (wheel_name(crate::VERSION), data.to_vec())];
        lab.set(|script| script.downloads = files.into());
    };
    let nothing = || assert!(!lab.paths.install.exists() && !lab.called("disable"));
    assert!(run().answer["error"].as_str().unwrap().contains("SHA256SUMS"));
    let good = format!("{}  {name}\n", sha256_hex(&data));
    for sums in
        [String::new(), good.replace("akdbx-", "other-"), format!("abc  {name}\n"), good.to_uppercase()]
    {
        publish(sums, &data);
        run().refused("names no ");
        nothing();
    }
    publish(good.clone(), b"changed");
    run().refused("does not match the release SHA256SUMS; nothing was installed");
    nothing();
    let other = b"no wheel";
    publish(format!("{}  {name}\n", sha256_hex(other)), other);
    run().refused("cannot be installed: it is not a valid wheel");
    nothing();
    publish(format!("{}  other.whl\n{}", "0".repeat(64), good.replace("  ", " *")), &data);
    run().ok();
    assert_eq!(entries(&lab.venv().join("bin")), wheel::PROGRAMS);
}

#[test]
fn a_named_wheel_is_checked_before_any_change() {
    let lab = Lab::linux();
    let vault = show(&lab.vault);
    let run = |path: &Path| {
        let words = ["--vault", &vault, "--wheel", path.to_str().unwrap()];
        lab.run_words(&[&TAILSCALE[..], &words].concat())
    };
    run(&lab.home.join("missing.whl")).refused("is not a file");
    run(&lab.home).refused("is not a file");
    let old = lab.home.join("akdbx-0.102.6-py3-none-any.whl");
    write(&old, "synthetic");
    run(&old).refused("akdbx-VERSION-py3-none-");
    assert!(lab.is_untouched());
}

#[test]
fn the_programs_replace_an_environment_of_another_kind() {
    let lab = Lab::linux();
    let bin = lab.venv().join("bin");
    folder(&bin, 0o755);
    write(&lab.venv().join("pyvenv.cfg"), "version = 3.12.10\n");
    folder(&lab.venv().join("lib/python3.12"), 0o755);
    symlink("/usr/bin/python3", bin.join("python")).unwrap();
    write(&bin.join("akdbx"), "#!/x/python\n");
    std::fs::set_permissions(bin.join("akdbx"), std::fs::Permissions::from_mode(0o755)).unwrap();
    // What an interrupted run left goes away.
    folder(&lab.paths.install.join("alice/.venv-new-0123/bin"), 0o700);
    let outcome = lab.tailscale(&[]).ok();
    assert!(outcome.has("changes", "install akdbx"));
    // No program of the earlier environment ran.
    let first = lab.calls().iter().position(|call| call.contains("/venv/bin/")).unwrap();
    assert!(lab.calls()[first].ends_with("akdbx status") || lab.calls()[first].contains(account::COMMAND));
    assert_eq!(entries(&lab.paths.install.join("alice")), ["venv"]);
    assert_eq!(
        (entries(&lab.venv()), entries(&bin)),
        (vec!["bin".to_owned()], wheel::PROGRAMS.map(str::to_owned).into())
    );
}

#[test]
fn an_incomplete_installation_is_made_again_and_a_complete_one_stays() {
    let lab = Lab::linux();
    lab.tailscale(&[]).ok();
    let (name, data) = (wheel_name(crate::VERSION), wheel_bytes(crate::VERSION, &wheel::PROGRAMS));
    let sums = format!("{}  {name}\n", sha256_hex(&data)).into_bytes();
    lab.set(|script| script.downloads = [("SHA256SUMS".to_owned(), sums), (name, data)].into());
    let program = lab.venv().join("bin/akdbx");
    let before = program.metadata().unwrap().ino();
    assert!(!lab.run_words(&[]).ok().has("changes", "install akdbx"));
    assert_eq!(program.metadata().unwrap().ino(), before);
    let set_mode =
        |path: &Path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    let other = lab.venv().join("bin/akdbx-extension-host");
    let damages: [&dyn Fn(); 5] = [
        &|| std::fs::remove_file(&other).unwrap(),
        &|| set_mode(&program, 0o775),
        &|| set_mode(&lab.venv().join("bin"), 0o777),
        &|| write(&lab.venv().join("bin/more"), "x"),
        &|| {
            std::fs::remove_file(&other).unwrap();
            symlink("/usr/bin/true", &other).unwrap();
        },
    ];
    for (index, damage) in damages.iter().enumerate() {
        damage();
        assert!(lab.run_words(&[]).ok().has("changes", "install akdbx"), "{index}");
        assert_eq!(
            (entries(&lab.venv().join("bin")), mode(&program)),
            (wheel::PROGRAMS.map(str::to_owned).into(), 0o755)
        );
        assert!(other.symlink_metadata().unwrap().is_file());
    }
    // Another version.
    lab.set(|script| script.installed_version = "0.0.1".into());
    assert!(lab.run_words(&[]).ok().has("changes", "install akdbx"));
}

#[test]
fn a_foreign_or_linked_folder_is_refused() {
    let lab = Lab::linux();
    let install = lab.paths.install.clone();
    folder(&install.join("alice"), 0o755);
    let elsewhere = lab.home.join("elsewhere");
    folder(&elsewhere, 0o755);
    symlink(&elsewhere, lab.venv()).unwrap();
    lab.tailscale(&[]).refused("exists and is not a folder of root");
    std::fs::remove_file(lab.venv()).unwrap();
    write(&lab.venv(), "a file");
    lab.tailscale(&[]).refused("exists and is not a folder of root");
    std::fs::remove_file(lab.venv()).unwrap();
    // A folder above it that others can change.
    folder(&install, 0o777);
    lab.tailscale(&[]).refused("must belong to root and be writable by root only");
    folder(&install, 0o755);
    std::fs::remove_dir(install.join("alice")).unwrap();
    symlink(&elsewhere, install.join("alice")).unwrap();
    lab.tailscale(&[]).refused("a part of this path is a symbolic link or not a folder");
    assert!(entries(&elsewhere).is_empty() && !lab.called("disable"));
}

#[test]
fn an_interrupted_installation_leaves_the_earlier_programs() {
    let lab = Lab::linux();
    lab.tailscale(&[]).ok();
    lab.set(|script| script.installed_version = "0.0.1".into());
    let program = lab.venv().join("bin/akdbx");
    write(&program, "the earlier program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let wheel = programs::read_wheel(&lab.wheel, Platform::Linux).unwrap();
    lab.set(|script| script.fail_sync = true);
    lab.with_system(|system| assert!(programs::install(system, &lab.venv(), &wheel).is_err()));
    assert_eq!(
        (read(&program), entries(&lab.paths.install.join("alice"))),
        ("the earlier program".into(), vec!["venv".into()])
    );
    lab.set(|script| script.fail_sync = false);
    lab.with_system(|system| programs::install(system, &lab.venv(), &wheel).unwrap());
    assert_eq!(read(&program), format!("program akdbx {}", crate::VERSION));
}

#[test]
fn a_planned_restart_is_in_the_record_before_the_programs_or_the_unit_change() {
    let lab = Lab::linux();
    lab.tailscale(&[]).ok();
    let seen = lab.set(|script| std::mem::take(&mut script.pending));
    assert!(
        seen.contains(&("install", true))
            && seen.contains(&("unit", true))
            && !seen.iter().any(|seen| !seen.1)
    );
    lab.run_words(&["--ssh-agent"]).ok();
    assert_eq!(lab.set(|script| std::mem::take(&mut script.pending)), [("unit", true)]);
}

/// The record that an earlier release wrote, with a Python environment at the place of the programs.
#[test]
fn an_isolation_of_an_earlier_release_is_updated_and_undone() {
    for update in [false, true] {
        let lab = Lab::linux();
        lab.tailscale(&["--vault-place", "move"]).ok();
        let bin = lab.venv().join("bin");
        for program in wheel::PROGRAMS {
            std::fs::remove_file(bin.join(program)).unwrap();
        }
        write(&lab.venv().join("pyvenv.cfg"), "version = 3.12.10\n");
        symlink("/usr/bin/python3", bin.join("python")).unwrap();
        let unit = read(&lab.unit());
        let program = bin.join("akdbx");
        let python = format!("{}\" \"-I\" \"-m\" \"akdbx.cli", bin.join("python").display());
        write(&lab.unit(), unit.replace(&*program.to_string_lossy(), &python));
        write(&lab.copy(), "the broker saved this");
        if update {
            let outcome = lab.run(&[]).ok();
            assert!(
                outcome.has("changes", "install akdbx")
                    && outcome.has("changes", "restart akdbx-alice.service")
            );
            assert_eq!((read(&lab.unit()), read(&lab.copy())), (unit, "the broker saved this".to_owned()));
        }
        lab.undo().ok();
        assert_eq!(read(&lab.vault), "the broker saved this");
        assert!(!lab.unit().exists() && !lab.record_path().exists());
    }
}
