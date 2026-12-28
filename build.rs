use std::{env, fs, path::PathBuf};

fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("output directory"));
    println!("cargo:rerun-if-changed=frontend/dist");
    println!("cargo:rerun-if-changed=datasets");
    println!("cargo:rerun-if-changed=migrations");

    for (source, destination) in [
        ("frontend/dist/index.html", "index.html"),
        ("frontend/dist/assets/adpath.js", "adpath.js"),
        ("frontend/dist/assets/adpath.css", "adpath.css"),
        (
            "frontend/dist/renderer/report-renderer.mjs",
            "report-renderer.mjs",
        ),
        (
            "datasets/nexuscorp/baseline.json",
            "nexuscorp-baseline.json",
        ),
        ("datasets/nexuscorp/current.json", "nexuscorp-current.json"),
    ] {
        let content = match fs::read(root.join(source)) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("could not read {source}: {error}"),
        };
        fs::write(out.join(destination), content).expect("write embedded asset");
    }
}
