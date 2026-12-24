//! Compile le programme noyau avec clang ; l'objet est embarqué dans l'agent.

use std::{env, path::Path, process::Command};

const SOURCE: &str = "ebpf/main.bpf.c";

fn main() {
    println!("cargo:rerun-if-changed={SOURCE}");
    println!("cargo:rerun-if-env-changed=CLANG");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    assert!(
        target_os == "linux",
        "shinra-agent ne se compile que pour Linux"
    );

    let output = Path::new(&env::var("OUT_DIR").expect("OUT_DIR")).join("shinra.bpf.o");
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    let mut command = Command::new(&clang);
    // `-g` produit le BTF, qui décrit les tables à aya.
    command.args([
        "-O2", "-g", "-Wall", "-Werror", "-target", "bpf", "-c", SOURCE, "-o",
    ]);
    command.arg(&output);
    // Debian et Ubuntu rangent `asm/types.h` dans un dossier par architecture.
    let multiarch = format!("/usr/include/{arch}-linux-gnu");
    if Path::new(&multiarch).exists() {
        command.arg(format!("-I{multiarch}"));
    }
    let status = command
        .status()
        .unwrap_or_else(|e| panic!("{clang} introuvable ({e}) : installez clang et libbpf-dev"));
    assert!(status.success(), "échec de la compilation de {SOURCE}");
}
