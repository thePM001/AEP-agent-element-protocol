//! Acceptance of BASEPLATE-010 on Linux, against the real component of `test-apps/hello`.

use std::io::{Read, Write};
use std::net::TcpStream;

use baseplate_bundle::{
    pack, write_archive, Access, Bundle, BundleError, Manifest, PublisherKey, MANIFEST_SCHEMA,
};
use baseplate_caps::AccessItem;
use baseplate_core::{serve, CoreError, Home};

const HELLO: &[u8] = include_bytes!("fixtures/hello.component.wasm");

fn manifest(folders: &[&str]) -> Manifest {
    Manifest {
        schema: MANIFEST_SCHEMA.into(),
        name: "hello".into(),
        version: "1.0.0".into(),
        publisher: "New Lisbon Agency".into(),
        key_id: "0000000000000000".into(),
        access: Access {
            folders: folders.iter().map(|f| f.to_string()).collect(),
            port: Some(18410),
            egress: Vec::new(),
        },
        nodelet: None,
    }
}

fn grants() -> Vec<AccessItem> {
    vec![AccessItem::Folder("data".into()), AccessItem::Port(18410)]
}

fn trusted_home() -> (tempfile::TempDir, Home, PublisherKey) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let key = PublisherKey::generate();
    home.trust(&key.public().to_bytes()).unwrap();
    (dir, home, key)
}

fn get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nhost: localhost\r\n\r\n").unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status = raw[9..12].parse().unwrap();
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[test]
fn signed_bundle_adds_starts_and_answers_http() {
    let (_dir, home, key) = trusted_home();
    let bundle = pack(&manifest(&["data"]), HELLO, &key).unwrap();
    let added = home.add(&bundle, &grants()).unwrap();
    assert_eq!(added.name, "hello");
    assert_eq!(home.list().unwrap().len(), 1);

    let app = home.load("hello").unwrap();
    assert!(
        app.cache_hit(),
        "add compiles ahead of time, so the first start comes from the cache"
    );
    let front = serve(app, 0).unwrap();
    let addr = front.addr();

    assert_eq!(get(addr, "/hello"), (200, "hello from baseplate".into()));
    assert_eq!(get(addr, "/_baseplate/health"), (200, "ok".into()));
    assert_eq!(get(addr, "/write"), (200, "written".into()));
    assert_eq!(
        std::fs::read_to_string(home.root().join("apps/hello/folders/data/note.txt")).unwrap(),
        "written by hello"
    );
    assert_eq!(get(addr, "/read"), (200, "written by hello".into()));
    assert_eq!(get(addr, "/nothing").0, 404);
    front.stop();

    let log = std::fs::read_to_string(home.root().join("logs/hello.log")).unwrap();
    assert!(log.contains("GET /hello 200"));
}

#[test]
fn access_outside_the_grants_is_denied_at_run_time() {
    let (_dir, home, key) = trusted_home();
    home.add(&pack(&manifest(&["data"]), HELLO, &key).unwrap(), &grants())
        .unwrap();
    let front = serve(home.load("hello").unwrap(), 0).unwrap();
    let (status, body) = get(front.addr(), "/secret");
    assert_eq!(status, 403);
    assert!(body.contains("not granted"), "{body}");
    let (status, body) = get(front.addr(), "/escape");
    assert_eq!(status, 403);
    assert!(body.contains("must stay inside"), "{body}");
    front.stop();
}

#[test]
fn a_looping_app_is_stopped_by_fuel() {
    let (_dir, home, key) = trusted_home();
    home.add(&pack(&manifest(&["data"]), HELLO, &key).unwrap(), &grants())
        .unwrap();
    let front = serve(home.load("hello").unwrap(), 0).unwrap();
    assert_eq!(get(front.addr(), "/loop").0, 500);
    assert_eq!(
        get(front.addr(), "/hello").0,
        200,
        "one runaway request does not stop the app"
    );
    front.stop();
}

#[test]
fn unsigned_bundle_is_refused() {
    let (_dir, home, key) = trusted_home();
    let mut m = manifest(&["data"]);
    m.key_id = key.public().key_id();
    let unsigned = write_archive(m.to_toml().as_bytes(), HELLO, None).unwrap();
    assert!(matches!(
        home.add(&unsigned, &grants()),
        Err(CoreError::Bundle(BundleError::Unsigned))
    ));
    assert!(home.list().unwrap().is_empty());
}

#[test]
fn tampered_bundle_is_refused() {
    let (_dir, home, key) = trusted_home();
    let bundle = Bundle::read(&pack(&manifest(&["data"]), HELLO, &key).unwrap()).unwrap();
    let mut component = bundle.component.clone();
    let last = component.len() - 1;
    component[last] ^= 0x01;
    let tampered = write_archive(
        &bundle.manifest_bytes,
        &component,
        bundle.signature.as_deref(),
    )
    .unwrap();
    assert!(matches!(
        home.add(&tampered, &grants()),
        Err(CoreError::Bundle(BundleError::BadSignature))
    ));
}

#[test]
fn bundle_from_an_untrusted_publisher_is_refused() {
    let (_dir, home, _key) = trusted_home();
    let stranger = PublisherKey::generate();
    let bundle = pack(&manifest(&["data"]), HELLO, &stranger).unwrap();
    assert!(matches!(
        home.add(&bundle, &grants()),
        Err(CoreError::Bundle(BundleError::UnknownPublisher(_)))
    ));
}

#[test]
fn bundle_that_asks_for_an_ungranted_folder_is_refused() {
    let (_dir, home, key) = trusted_home();
    let bundle = pack(&manifest(&["data", "secrets"]), HELLO, &key).unwrap();
    match home.add(&bundle, &grants()) {
        Err(CoreError::AccessNotGranted(missing)) => {
            assert_eq!(missing, vec![AccessItem::Folder("secrets".into())]);
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(home.list().unwrap().is_empty());
}

#[test]
fn bundle_changed_on_disk_after_add_never_runs() {
    let (_dir, home, key) = trusted_home();
    home.add(&pack(&manifest(&["data"]), HELLO, &key).unwrap(), &grants())
        .unwrap();
    let path = home.root().join("apps/hello/app.nlab");
    let bundle = Bundle::read(&std::fs::read(&path).unwrap()).unwrap();
    let mut wider = bundle.manifest.clone();
    wider.access.folders.push("secrets".into());
    let swapped = write_archive(
        wider.to_toml().as_bytes(),
        &bundle.component,
        bundle.signature.as_deref(),
    )
    .unwrap();
    std::fs::write(&path, swapped).unwrap();
    assert!(matches!(
        home.load("hello"),
        Err(CoreError::Bundle(BundleError::BadSignature))
    ));
}

#[test]
fn second_start_uses_the_ahead_of_time_cache() {
    let (_dir, home, key) = trusted_home();
    home.add(&pack(&manifest(&["data"]), HELLO, &key).unwrap(), &grants())
        .unwrap();
    for entry in std::fs::read_dir(home.root().join("cache")).unwrap() {
        std::fs::remove_file(entry.unwrap().path()).unwrap();
    }
    assert!(
        !home.load("hello").unwrap().cache_hit(),
        "an empty cache compiles"
    );
    assert!(
        home.load("hello").unwrap().cache_hit(),
        "the next start loads from the cache"
    );
}

#[test]
fn remove_keeps_or_deletes_the_data() {
    let (_dir, home, key) = trusted_home();
    let bundle = pack(&manifest(&["data"]), HELLO, &key).unwrap();
    home.add(&bundle, &grants()).unwrap();
    std::fs::write(home.root().join("apps/hello/folders/data/keep.txt"), b"k").unwrap();
    home.remove("hello", true).unwrap();
    assert!(home
        .root()
        .join("apps/hello/folders/data/keep.txt")
        .exists());
    assert!(home.list().unwrap().is_empty());
    home.add(&bundle, &grants()).unwrap();
    home.remove("hello", false).unwrap();
    assert!(!home.root().join("apps/hello").exists());
    assert!(matches!(
        home.remove("hello", false),
        Err(CoreError::NotAdded(_))
    ));
}

#[test]
fn serving_on_an_ungranted_port_is_refused() {
    let (_dir, home, key) = trusted_home();
    home.add(&pack(&manifest(&["data"]), HELLO, &key).unwrap(), &grants())
        .unwrap();
    assert!(matches!(
        serve(home.load("hello").unwrap(), 18999),
        Err(CoreError::AccessNotGranted(_))
    ));
}
