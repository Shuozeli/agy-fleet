use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Allow building cleanly on macOS Homebrew setups where /opt/homebrew/bin may not be in PATH.
    if std::env::var_os("PROTOC").is_none() {
        for candidate in ["/opt/homebrew/bin/protoc", "/usr/local/bin/protoc"] {
            if Path::new(candidate).exists() {
                std::env::set_var("PROTOC", candidate);
                break;
            }
        }
    }

    let proto_file = "../../proto/agyfleet/v1/fleet.proto";
    let proto_include = "../../proto";

    println!("cargo:rerun-if-changed={proto_file}");

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&[proto_file], &[proto_include])?;

    Ok(())
}
