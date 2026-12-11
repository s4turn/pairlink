mod authority;

use pairlink::{run_gateway, Bridge, Result, Vault};
use serde_json::Value;
use std::{
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const USAGE: &str = "Usage:
  pairlink mailbox <listen-address> <spool.sqlite>
  pairlink request <vault.sqlite> <private-key-file>   # JSON request on stdin
  pairlink pair-code <vault.sqlite> <private-key-file>
  pairlink pair-direct <vault.sqlite> <private-key-file>
  pairlink authority <vault.sqlite> <private-key-file> <directory.json> <relay-origin> [--once]
  pairlink gateway <vault.sqlite> <private-key-file> <service> <listen-address> <loopback-backend-address>
  pairlink fetch <vault.sqlite> <private-key-file> <peer-id> <service> <host:port> <path>
  pairlink bridge <vault.sqlite> <private-key-file> <token-file> <peer-id> <service> <host:port> <loopback-listen>";

fn private_file(path: &str, may_create: bool) -> Result<Zeroizing<String>> {
    let path = PathBuf::from(path);
    if path.exists() {
        return Ok(Zeroizing::new(std::fs::read_to_string(&path)?));
    }
    if !may_create {
        return Err("vault exists and its key file is missing".into());
    }
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::getrandom(&mut *seed)?;
    let key = Zeroizing::new(hex::encode(*seed));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    file.write_all(key.as_bytes())?;
    file.sync_all()?;
    Ok(key)
}

fn open_vault(vault: &str, key_file: &str) -> Result<Vault> {
    let key = private_file(key_file, !std::path::Path::new(vault).exists())?;
    Vault::open(vault, key.trim())
}

fn display_pair_code(result: &Value) -> Result<()> {
    let code = result["code"]
        .as_str()
        .ok_or("could not read pairing code")?;
    let image = qrcode::QrCode::new(code.as_bytes())?
        .render::<qrcode::render::unicode::Dense1x2>()
        .module_dimensions(1, 1)
        .build();
    for line in image.lines() {
        println!("\x1b[30;107m{line}\x1b[0m");
    }
    io::stdout().flush()?;
    Ok(())
}

fn pair_direct(vault: &Vault) -> Result<()> {
    eprintln!("Use a private terminal and a local QR reader. On the other device, scan this in-person offer.");
    display_pair_code(&vault.request(&serde_json::json!({"op":"pair_start"}))?)?;
    eprintln!("Read the other device's reply QR into this terminal and press Enter.");
    let mut reply = Zeroizing::new(String::new());
    io::stdin().lock().take(32_769).read_line(&mut reply)?;
    if reply.len() > 32_768 {
        return Err("pairing reply is too large".into());
    }
    let result = vault.request(&serde_json::json!({"op":"pair_finish","code":reply.trim()}))?;
    eprintln!("Scan this final confirmation with the other device to finish pairing.");
    display_pair_code(&result)
}

fn run() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [command, listen, spool] if command == "mailbox" => {
            let relay = pairlink::Relay::bind(listen.parse()?, Some(PathBuf::from(spool)))?;
            pairlink::announce(io::stdout(), &relay)?;
            relay.serve()
        }
        [command, vault, key] if command == "request" => {
            let mut bytes = Zeroizing::new(Vec::new());
            io::stdin().take(32_769).read_to_end(&mut bytes)?;
            if bytes.len() > 32_768 {
                return Err("request too large".into());
            }
            let request = serde_json::from_slice::<Value>(&bytes)?;
            let reply = open_vault(vault, key)?.request(&request)?;
            println!("{}", serde_json::to_string(&reply)?);
            Ok(())
        }
        [command, vault, key] if command == "pair-code" => {
            let request = serde_json::json!({"op":"pair_start","mail":true});
            let result = open_vault(vault, key)?.request(&request)?;
            display_pair_code(&result)
        }
        [command, vault, key] if command == "pair-direct" => pair_direct(&open_vault(vault, key)?),
        [command, vault, key, directory, relay] if command == "authority" => {
            authority::serve(open_vault(vault, key)?, Path::new(directory), relay, false)
        }
        [command, vault, key, directory, relay, flag]
            if command == "authority" && flag == "--once" =>
        {
            authority::serve(open_vault(vault, key)?, Path::new(directory), relay, true)
        }
        [command, vault, key, service, listen, backend] if command == "gateway" => run_gateway(
            open_vault(vault, key)?,
            service,
            listen.parse()?,
            backend.parse()?,
        ),
        [command, vault, key, peer, service, address, path] if command == "fetch" => {
            let reply = open_vault(vault, key)?.fetch_service(peer, service, address, path)?;
            io::stdout().write_all(&reply.body)?;
            let code = reply.status;
            if (200..300).contains(&code) {
                Ok(())
            } else {
                Err(format!("service returned HTTP {code}").into())
            }
        }
        [command, vault, key, token, peer, service, address, listen] if command == "bridge" => {
            let vault_key = private_file(key, !std::path::Path::new(vault).exists())?;
            let bridge_token = private_file(token, true)?;
            if bridge_token.trim() == vault_key.trim() {
                return Err(
                    "use a different file for the local bridge token and the vault key".into(),
                );
            }
            let bridge = Bridge::bind(
                Vault::open(vault, vault_key.trim())?,
                listen.parse()?,
                bridge_token.trim().as_bytes(),
            )?;
            println!(
                "Desktop HTTP bridge listening on http://{}",
                bridge.address()
            );
            bridge.serve(peer, service, address)
        }
        [flag] if flag == "help" || flag == "--help" => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
