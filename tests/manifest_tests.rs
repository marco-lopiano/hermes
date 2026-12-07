use std::fs;
use std::path::Path;

use hermes::manifest::{
    build_manifest, hash_file, local_file_matches, normalize_rel_path, safe_dest_path, scan_folder,
    validate_rel_path,
};
use hermes::{config, AppError};

fn write(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

#[test]
fn accepts_normal_cg_paths() {
    for ok in [
        "scene.usda",
        "assets/chair/chair.usdc",
        "textures/wood.1001.exr",
        "textures/wood.1002.tx",
        "audio/dialogue take 3.wav",
        "packages/prop.usdz",
        "weird/fïlé ñame.flac",
        "a/b/c/d/e/f.png",
        "..hidden_but_fine.usda",
        "dir.with.dots/file..name.usd",
    ] {
        let p = validate_rel_path(ok).unwrap_or_else(|e| panic!("{ok} rejected: {e}"));
        assert!(p.is_relative());
    }
}

#[test]
fn rejects_traversal_and_absolute_paths() {
    for bad in [
        "",
        "/etc/passwd",
        "\\windows\\system32",
        "../escape.usda",
        "textures/../../escape.exr",
        "a/..",
        "..",
        ".",
        "./scene.usda",
        "a/./b",
        "a//b",
        "a/b/",
        "C:/Windows/evil.dll",
        "C:evil",
        "c:\\evil",
        "textures\\..\\..\\evil",
        "\\\\server\\share\\x",
        "file.txt:stream",
        "nul\0byte",
        "ctrl\nchar",
    ] {
        match validate_rel_path(bad) {
            Err(AppError::PathTraversal(_)) => {}
            other => panic!("{bad:?} should be rejected, got {other:?}"),
        }
    }
}

#[test]
fn normalizes_platform_paths_to_forward_slashes() {
    let root = Path::new("/proj");
    let p = root.join("assets").join("chair").join("chair.usdc");
    assert_eq!(normalize_rel_path(root, &p).unwrap(), "assets/chair/chair.usdc");
    assert!(normalize_rel_path(root, Path::new("/elsewhere/x.usda")).is_err());
}

#[test]
fn safe_dest_path_stays_inside_destination() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path();
    let p = safe_dest_path(dest, "textures/wood.1001.exr").unwrap();
    assert_eq!(p, dest.join("textures").join("wood.1001.exr"));
    assert!(matches!(safe_dest_path(dest, "../x"), Err(AppError::PathTraversal(_))));
}

#[cfg(unix)]
#[test]
fn safe_dest_path_rejects_symlink_escape() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let dest = dir.path();
    std::os::unix::fs::symlink(outside.path(), dest.join("link")).unwrap();
    assert!(matches!(
        safe_dest_path(dest, "link/evil.usda"),
        Err(AppError::PathTraversal(_))
    ));
}

#[test]
fn scanner_applies_cg_ignore_rules_and_keeps_project_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let keep = [
        "shot.usda",
        "layers/anim.usdc",
        "layers/fx.usd",
        "pkg/prop.usdz",
        "textures/wood.1001.exr",
        "textures/wood.1002.exr",
        "textures/wood.1001.tx",
        "textures/albedo.png",
        "textures/ref.jpg",
        "audio/score.wav",
        "audio/fx.flac",
        "audio/amb.ogg",
    ];
    let drop = [
        ".DS_Store",
        "textures/.DS_Store",
        "Thumbs.db",
        ".git/HEAD",
        ".git/objects/ab/cdef",
        "maya/.mayaSwatches/scene.ma.swatches",
        "houdini/shot.hip.lc",
        "blender/scene.blend1",
        "notes/.notes.txt.swp",
        "scene.usda~",
        "~$report.docx",
        "build/.~lock.sheet.ods#",
        "layers/anim.usdc.lock",
    ];
    for f in keep.iter().chain(drop.iter()) {
        write(root, f, f.as_bytes());
    }

    let files = scan_folder(root).unwrap();
    let mut got: Vec<_> = files.iter().map(|f| f.rel_path.as_str()).collect();
    got.sort();
    let mut want = keep.to_vec();
    want.sort();
    assert_eq!(got, want);

    for f in &files {
        assert!(!f.rel_path.contains('\\'));
        assert_eq!(f.size, f.rel_path.len() as u64);
    }
}

#[test]
fn ignore_rules_on_rel_paths() {
    assert!(config::is_ignored_rel_path(".git/config"));
    assert!(config::is_ignored_rel_path("a/.mayaSwatches/b"));
    assert!(config::is_ignored_rel_path("x/Thumbs.db"));
    assert!(config::is_ignored_rel_path("a/b.HIP.LC"));
    assert!(!config::is_ignored_rel_path("textures/wood.<UDIM>.exr"));
    assert!(!config::is_ignored_rel_path("a/scene.usda"));
}

#[test]
fn manifest_hashes_match_blake3_and_detect_changes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "a.usda", b"#usda 1.0\n");
    write(root, "tex/b.1001.exr", &vec![7u8; 100_000]);
    write(root, "empty.wav", b"");

    let m = build_manifest(root).unwrap();
    assert_eq!(m.entries.len(), 3);
    assert_eq!(m.total_bytes(), 10 + 100_000);
    let a = m.entries.iter().find(|e| e.rel_path == "a.usda").unwrap();
    assert_eq!(a.hash, *blake3::hash(b"#usda 1.0\n").as_bytes());
    assert_eq!(hash_file(&root.join("a.usda")).unwrap(), a.hash);

    assert!(local_file_matches(&root.join("a.usda"), a.size, &a.hash));
    write(root, "a.usda", b"#usda 1.0\r");
    assert!(!local_file_matches(&root.join("a.usda"), a.size, &a.hash));
    assert!(!local_file_matches(&root.join("missing.usda"), a.size, &a.hash));
}

#[test]
fn scanning_a_missing_folder_fails_cleanly() {
    assert!(matches!(
        scan_folder(Path::new("/definitely/not/here")),
        Err(AppError::BadFolder(_))
    ));
}
