use chacha20poly1305::{aead::{KeyInit, OsRng}, XChaCha20Poly1305};
use sinev::{ads::Region, broker, parse_dotenv, private_file, to_dotenv, Env, Store};
use std::process::Command;
use std::{error::Error, fs, io::Write, path::Path, sync::atomic::{AtomicBool, Ordering}};

const REGION: i64 = 5353;
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: i32) { STOP.store(true, Ordering::SeqCst); }
extern "C" { fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize; }

const USAGE: &str = "usage:
  sinev keygen <keyfile>
  sinev import <keyfile> <store-dir> <group> <dotenv-file>
  sinev keys   <keyfile> <store-dir> <group>
  sinev list    <keyfile> <store-dir>
  sinev export  <keyfile> <store-dir> <group> <new-file>
  sinev restore <keyfile> <store-dir> <group>
  sinev delete  <keyfile> <store-dir> <group>
  sinev token  <keyfile> <store-dir> <group>...
  sinev revoke <keyfile> <store-dir>            (token in SINEV_TOKEN)
  sinev serve  <keyfile> <store-dir>
  sinev get    <group>...                       (token in SINEV_TOKEN)
  sinev run    <group>... -- <command> [args]   (token in SINEV_TOKEN)";

fn open(keyfile: &str, dir: &str) -> Result<Store, Box<dyn Error>> {
    let key: [u8; 32] = fs::read(keyfile)?.try_into().map_err(|_| "key file must be 32 bytes")?;
    Ok(Store::open(dir, &key).map_err(|e| format!("{e:?}"))?)
}

fn user_group(group: &str) -> Result<&str, Box<dyn Error>> {
    if group.starts_with('_') {
        return Err("group names starting with _ are reserved".into());
    }
    Ok(group)
}

/// Replaces this process on Unix; Windows has no exec, so wait for the child.
fn launch(command: &mut Command) -> std::io::Result<()> {
    #[cfg(unix)]
    return Err(std::os::unix::process::CommandExt::exec(command));
    #[cfg(not(unix))]
    std::process::exit(command.status()?.code().unwrap_or(1));
}

/// All requested groups or nothing. Later groups override earlier ones.
fn fetch(groups: &[&str]) -> Result<Env, Box<dyn Error>> {
    let token = std::env::var("SINEV_TOKEN").map_err(|_| "SINEV_TOKEN is not set")?;
    // The region is detached when this returns, before any exec.
    let region = Region::attach(REGION).map_err(|e| format!("SINEV is not running (ADS error {e})"))?;
    let reply: serde_json::Value = serde_json::from_str(&broker::request(&region, &token, groups)?)?;
    if reply["status"] != "OK" {
        return Err(format!("SINEV refused: {}", reply["code"]).into());
    }
    if reply["denied"].as_array().map_or(true, |d| !d.is_empty()) {
        return Err(format!("not permitted or not found: {}", reply["denied"]).into());
    }
    let mut env = Env::new();
    for group in groups {
        env.extend(serde_json::from_value::<Env>(reply["granted"][*group].clone())?);
    }
    Ok(env)
}

fn run(args: &[&str]) -> Result<(), Box<dyn Error>> {
    match args {
        ["keygen", path] => {
            // create_new: never overwrite an existing key.
            private_file(Path::new(path))?.write_all(&XChaCha20Poly1305::generate_key(&mut OsRng))?;
        }
        ["import", key, dir, group, file] => {
            user_group(group)?;
            let env = parse_dotenv(&fs::read(file)?).map_err(|_| "could not parse dotenv file")?;
            open(key, dir)?.put(group, &env).map_err(|e| format!("{e:?}"))?;
            println!("imported {} variables into {group}", env.len());
        }
        ["keys", key, dir, group] => {
            // Names only, so values do not end up in terminal history or logs.
            for name in open(key, dir)?.get(user_group(group)?).map_err(|e| format!("{e:?}"))?.keys() {
                println!("{name}");
            }
        }
        ["list", key, dir] => {
            for name in open(key, dir)?.list().map_err(|e| format!("{e:?}"))? {
                println!("{name}");
            }
        }
        ["export", key, dir, group, file] => {
            let env = open(key, dir)?.get(user_group(group)?).map_err(|e| format!("{e:?}"))?;
            // Never overwrites: the output holds plaintext secrets.
            private_file(Path::new(file))?.write_all(to_dotenv(&env).as_bytes())?;
        }
        ["restore", key, dir, group] => {
            open(key, dir)?.restore(user_group(group)?).map_err(|e| format!("{e:?}"))?;
        }
        ["delete", key, dir, group] => {
            open(key, dir)?.delete(user_group(group)?).map_err(|e| format!("{e:?}"))?;
        }
        ["token", key, dir, groups @ ..] if !groups.is_empty() => {
            let store = open(key, dir)?;
            println!("{}", broker::create_token(&store, groups).map_err(|e| format!("{e:?}"))?);
        }
        ["revoke", key, dir] => {
            let token = std::env::var("SINEV_TOKEN")?;
            let found = broker::revoke_token(&open(key, dir)?, &token).map_err(|e| format!("{e:?}"))?;
            println!("{}", if found { "revoked" } else { "no such token" });
        }
        ["serve", key, dir] => {
            let store = open(key, dir)?;
            let region = Region::create_or_recover(REGION)
                .map_err(|e| format!("could not create ADS region (error {e})"))?;
            // SIGINT and SIGTERM: leave the loop so the region gets removed.
            unsafe { signal(2, stop); signal(15, stop); }
            eprintln!("serving on ADS region {REGION}");
            broker::serve(&store, &region, || !STOP.load(Ordering::SeqCst));
        }
        ["get", groups @ ..] if !groups.is_empty() => {
            let token = std::env::var("SINEV_TOKEN")?;
            let region = Region::attach(REGION).map_err(|e| format!("SINEV is not running (ADS error {e})"))?;
            println!("{}", broker::request(&region, &token, groups)?);
        }
        ["run", rest @ ..] => {
            let split = rest.iter().position(|a| *a == "--").ok_or(USAGE)?;
            let (groups, command) = (&rest[..split], &rest[split + 1..]);
            let (Some(program), false) = (command.first(), groups.is_empty()) else {
                return Err(USAGE.into());
            };
            let env = fetch(groups)?;
            // exec replaces this process, so signals and exit codes behave normally.
            let mut child = Command::new(program);
            child.args(&command[1..]).env_remove("SINEV_TOKEN").envs(env);
            launch(&mut child).map_err(|e| format!("could not run {program}: {e}"))?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(e) = run(&args) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
