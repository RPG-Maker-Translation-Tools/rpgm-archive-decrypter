use rpgmad_lib::{Engine, decrypt_in_place, encrypt_to_vec};
use std::{env, fs, fs::File, io::Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [source, output] = args.as_slice() else {
        return Err("usage: basic Game.rgss3a selection.rgss3a".into());
    };

    let mut bytes = fs::read(source)?;
    let first = decrypt_in_place(&mut bytes)?.next().ok_or("empty archive")?;
    if first.path_components().is_none() {
        return Err("unsafe entry path".into());
    }

    File::create_new(output)?.write_all(&encrypt_to_vec([first], Engine::Vxace)?)?;
    Ok(())
}
