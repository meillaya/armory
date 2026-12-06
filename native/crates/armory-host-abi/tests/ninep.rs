//! Tests for the 9p mount/`--put` configuration (the wire server is a
//! documented TODO; these cover the surface the host CLI uses).

use armory_host_abi::{
    normalize_guest_path, MountSpec, NinepConfig, PutSpec, P9_MSIZE, P9_PORT, P9_VERSION,
};

#[test]
fn guest_paths_are_normalized_and_checked() {
    assert_eq!(normalize_guest_path("/a//b/").unwrap(), "/a/b");
    assert_eq!(normalize_guest_path("/a/./b").unwrap(), "/a/b");
    assert_eq!(normalize_guest_path("/x").unwrap(), "/x");
    for bad in ["", "a/b", "/", "/a/../b", "/a\0b", "/a,b"] {
        assert!(normalize_guest_path(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn mount_command_and_unmount_command() {
    assert_eq!(P9_PORT, 564);
    assert_eq!(P9_MSIZE, 128 * 1024);
    assert_eq!(P9_VERSION, "9P2000.L");

    let mount = MountSpec::new("/mnt/host").unwrap();
    assert_eq!(mount.guest_path, "/mnt/host");
    assert!(!mount.read_only);
    assert_eq!(mount.request_timeout_ms, 30_000);
    assert_eq!(
        mount.mount_argv("m0"),
        vec!["/usr/bin/kwbox", "9p", "m0", "/mnt/host"]
    );
    assert_eq!(mount.umount_argv(), vec!["umount", "/mnt/host"]);

    let ro = MountSpec::new("/work").unwrap().read_only();
    assert_eq!(
        ro.mount_argv("m1"),
        vec!["/usr/bin/kwbox", "9p", "m1", "/work", "ro"]
    );
}

#[test]
fn put_spec_parses_and_plans_the_copy() {
    let put = PutSpec::parse("/host/bin/tool:/usr/local/bin/tool:0755").unwrap();
    assert_eq!(put.host_path, "/host/bin/tool");
    assert_eq!(put.guest_path, "/usr/local/bin/tool");
    assert_eq!(put.mode, 0o755);
    assert_eq!(put.host_dir(), "/host/bin");
    assert_eq!(put.file_name().unwrap(), "tool");
    assert_eq!(PutSpec::mount_path(0), "/run/armory-put/0");
    let mount = put.mount_spec(0).unwrap();
    assert_eq!(mount.guest_path, "/run/armory-put/0");
    assert!(mount.read_only);
    let plan = put.copy_argv(0).unwrap();
    assert_eq!(
        plan,
        vec![
            vec!["mkdir", "-p", "/usr/local/bin"],
            vec!["cp", "/run/armory-put/0/tool", "/usr/local/bin/tool"],
            vec!["chmod", "755", "/usr/local/bin/tool"],
        ]
    );

    let default = PutSpec::parse("tool:/tool").unwrap();
    assert_eq!(default.mode, 0o644);
    assert_eq!(
        default.copy_argv(2).unwrap()[1][1],
        "/run/armory-put/2/tool"
    );
    assert_eq!(default.copy_argv(2).unwrap()[0][2], "/");

    for bad in [
        "tool",
        ":/x",
        "tool:",
        "tool:relative",
        "tool:/x:99",
        "tool:/x:abc",
        "tool:/x:0755:extra",
    ] {
        assert!(PutSpec::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn ninep_config_keeps_mounts_and_puts_together() {
    let mut config = NinepConfig::new();
    assert_eq!(config.port, P9_PORT);
    config.add_mount(MountSpec::new("/mnt/a").unwrap(), "m0");
    config.add_mount(MountSpec::new("/mnt/b").unwrap().read_only(), "m1");
    config.add_put(PutSpec::parse("f:/x:0600").unwrap());
    assert_eq!(
        config.mount_argv(1).unwrap(),
        vec!["/usr/bin/kwbox", "9p", "m1", "/mnt/b", "ro"]
    );
    assert_eq!(config.put_mounts().unwrap().len(), 1);
    assert_eq!(config.put_argv(0).unwrap()[2][1], "600");
    assert!(config.mount_argv(2).is_err());
    assert!(config.put_argv(1).is_err());
    assert_eq!(
        serde_json::from_str::<NinepConfig>(&serde_json::to_string(&config).unwrap()).unwrap(),
        config
    );
}
