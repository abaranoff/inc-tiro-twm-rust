//! Sets up guest memory and starts the game.
//!
//! The game's data sections are read from the player's own files at run time,
//! at the same addresses the recompiler used.

use crate::cpu::{Cpu, GuestFn, Host, IMPORT_BASE};
use crate::{host, pe};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const STACK_TOP: u32 = 0x7000_0000;
const STACK_SIZE: u32 = 0x0040_0000;
const THREAD_BLOCK: u32 = 0x7ffd_0000;
/// Rust frames stand in for the guest's calls, so the host stack has to be deep.
const HOST_STACK: usize = 512 * 1024 * 1024;

/// DLLs Windows would start before the program, dependencies first. The others
/// wait for LoadLibrary.
const STARTED_FIRST: &[&str] = &["msvcrt.dll", "msvcirt.dll", "newtoolsr.dll"];

pub struct Module {
    pub file: &'static str,
    pub base: u32,
    pub sha256: &'static str,
    /// The version players know the game by, from `recompVersionNames`, such
    /// as `GOG release 1.52e`, on the program's module. The launcher shows it.
    pub name: &'static str,
}

/// The name of the version in a folder or disc image that passed `check_files` or
/// `check_image`: its files match the hashes, so it's the version the program's module names.
pub(crate) fn version_in(game: &Game) -> Option<&'static str> {
    Some(game.modules.first()?.name).filter(|name| !name.is_empty())
}

/// Writes a checked file's hash to `recomp.log`, so a player's log says which
/// version they have even when it isn't a supported one. Once per file and
/// contents, since the launcher checks again whenever the folder changes.
fn log_hash(module: &Module, place: &str, size: usize, found: &str) {
    static LOGGED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let key = format!("{place} {found}");
    let mut logged = LOGGED.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !logged.contains(&key) {
        let verdict = if found == module.sha256 { "supported" } else { "different version" };
        crate::runlog::line(&format!("checked {} ({place}): {size} bytes, sha256 {found}, {verdict}", module.file));
        logged.push(key);
    }
}

/// Where the game's files sit on a disc: the folder holding the program, with
/// the program's own folders in its name taken off, such as `GAME/` for a disc
/// with `GAME/PROGRAM.EXE`, or "" for the disc's top.
fn image_root(game: &Game, files: &[host::disc::Entry]) -> Option<String> {
    let program = game.modules.first()?.file.to_lowercase();
    let suffix = format!("/{program}");
    let mut roots: Vec<String> = files
        .iter()
        .map(|entry| entry.path.to_lowercase())
        .filter_map(|path| if path == program { Some(String::new()) } else { path.strip_suffix(&suffix).map(|root| format!("{root}/")) })
        .collect();
    // The shallowest copy, since a disc can carry a second one deeper down.
    roots.sort_by_key(|root| root.matches('/').count());
    let root = roots.into_iter().next()?;
    // Back to the disc's spelling, for the unpacked folder's name.
    let spelled = files.iter().find(|entry| entry.path.to_lowercase().starts_with(&root)).map(|entry| entry.path[..root.len()].to_string());
    Some(spelled.unwrap_or(root))
}

/// Checks a disc image as `check_files` checks a folder, with a reason short
/// enough for the launcher. Gives where on the disc the game is.
pub(crate) fn check_image(game: &Game, image: &std::path::Path) -> Result<String, String> {
    let mut disc = host::disc::Disc::open(image).map_err(|_| "Not a disc image this can read".to_string())?;
    let files = disc.files();
    // The count tells a disc of something else from an image that couldn't be
    // read: that one has no files at all.
    let root = image_root(game, &files).ok_or_else(|| format!("Not this game's disc ({} files)", files.len()))?;
    for module in game.modules {
        let place = format!("{root}{}", module.file);
        let entry = files.iter().find(|entry| entry.path.eq_ignore_ascii_case(&place)).ok_or_else(|| format!("Not on the disc: {}", module.file))?;
        let data = disc.read(entry).map_err(|_| "The disc image is damaged".to_string())?;
        let found: String = Sha256::digest(&data).iter().map(|byte| format!("{byte:02x}")).collect();
        log_hash(module, &format!("{} : {place}", image.display()), data.len(), &found);
        if found != module.sha256 {
            return Err("This disc is a different version".to_string());
        }
    }
    Ok(root)
}

/// The game folder's name that every port knows: where earlier builds unpacked discs,
/// and where a player may put the game's files by hand.
const PLAIN_FOLDER: &str = "game";

/// The folder a port unpacks or copies a disc into, `<program>-game`, so that ports whose
/// programs are in one folder each keep their own.
pub(crate) fn own_folder_name() -> String {
    format!("{}-game", host::launcher::program_name())
}

/// Where a disc's files go under `base`, and whether they're there already: the port's own
/// folder, or a `game` that `holds` them, which stays in use, with its saves.
fn game_copy(base: &std::path::Path, holds: impl Fn(&std::path::Path) -> bool) -> (std::path::PathBuf, bool) {
    let own = base.join(own_folder_name());
    match [own.clone(), base.join(PLAIN_FOLDER)].into_iter().find(|folder| holds(folder)) {
        Some(copy) => (copy, true),
        None => (own, false),
    }
}

/// Unpacks a disc image that `check_image` passed into `<program>-game` beside the program
/// (or in the XDG data folder, when the player chose it), unless that's done, and gives the
/// game's folder in it. `progress` gets the bytes written so far and the total.
pub(crate) fn unpack_image(game: &Game, image: &std::path::Path, progress: &mut dyn FnMut(u64, u64)) -> Result<String, String> {
    let root = check_image(game, image)?;
    let inside = |target: &std::path::Path| target.join(root.trim_end_matches('/')).display().to_string();
    let base = host::launcher::files_folder().unwrap_or_default();
    let (target, done) = game_copy(&base, |folder| check_files(game, &inside(folder)).is_ok());
    if !done {
        if target.exists() {
            return Err(format!("{} is in the way: it holds other files. Move or delete it.", target.display()));
        }
        host::disc::unpack(image, &target, progress)?;
    }
    Ok(inside(&target))
}

/// The drive behind a read-only folder that is a mounted CD or DVD, read like a disc image.
pub(crate) fn disc_drive(folder: &std::path::Path) -> Option<std::path::PathBuf> {
    (folder.is_dir() && !host::disc::is_writable(folder)).then(|| host::disc::drive_of(folder)).flatten()
}

/// A game folder that can't be written to, such as a mounted CD or DVD, is copied into
/// `<program>-game` beside the program, since the game writes its saves and settings beside
/// its files. Gives the folder to use: the copy, or `folder` itself when it's writable.
pub(crate) fn copy_read_only(game: &Game, folder: &str, progress: &mut dyn FnMut(u64, u64)) -> Result<String, String> {
    let path = std::path::Path::new(folder);
    if !path.is_dir() || host::disc::is_writable(path) {
        return Ok(folder.to_string());
    }
    let base = host::launcher::files_folder().unwrap_or_default();
    let (target, done) = game_copy(&base, |copy| check_files(game, &copy.display().to_string()).is_ok());
    let copy = target.display().to_string();
    if done {
        return Ok(copy);
    }
    if target.exists() {
        return Err(format!("{folder} can't be written to, and {copy} is in the way of a copy: it holds other files. Move or delete it."));
    }
    host::disc::copy_folder(path, &target, progress)?;
    Ok(copy)
}

/// How far down a disc's copy is searched for the game, since a disc can hold it in a folder.
const COPY_DEPTH: usize = 2;

/// The copy this port made of a disc, found without reading the disc: where it unpacks or
/// copies to, and the folders in there.
fn kept_copy(game: &Game) -> Option<String> {
    let base = host::launcher::files_folder().unwrap_or_default();
    [own_folder_name(), PLAIN_FOLDER.to_string()].iter().find_map(|name| game_inside(game, &base.join(name), COPY_DEPTH))
}

fn game_inside(game: &Game, folder: &std::path::Path, deeper: usize) -> Option<String> {
    let text = folder.display().to_string();
    if find_file(&text, game.modules.first()?.file).is_some() && check_files(game, &text).is_ok() {
        return Some(text);
    }
    if deeper == 0 {
        return None;
    }
    let mut inside: Vec<_> = std::fs::read_dir(folder).ok()?.flatten().map(|entry| entry.path()).filter(|path| path.is_dir()).collect();
    inside.sort();
    inside.iter().find_map(|folder| game_inside(game, folder, deeper - 1))
}

/// Whether what was chosen can't be read any more: a deleted or moved image or folder, or a
/// drive with no disc in it.
fn gone(chosen: &str) -> bool {
    let path = std::path::Path::new(chosen);
    if host::disc::is_drive(path) {
        host::disc::Disc::open(path).is_err()
    } else {
        !chosen.is_empty() && !path.exists()
    }
}

/// Whether the game can't run from the chosen place itself: a disc image, a folder that can't
/// be written to, or a place that's gone.
fn runs_from_a_copy(chosen: &str) -> bool {
    let path = std::path::Path::new(chosen);
    gone(chosen) || host::disc::is_image(path) || (path.is_dir() && !host::disc::is_writable(path))
}

/// The copy that runs for a choice that's gone, such as a disc taken out again.
pub(crate) fn stand_in(game: &Game, chosen: &str) -> Option<String> {
    gone(chosen).then(|| kept_copy(game)).flatten()
}

/// The folder holding the files the game would run from, without writing anything or reading
/// a disc: a disc's copy once it's made, else the chosen place.
pub(crate) fn files_of(game: &Game, chosen: &str) -> String {
    runs_from_a_copy(chosen).then(|| kept_copy(game)).flatten().unwrap_or_else(|| chosen.to_string())
}

/// Whether nothing is left to unpack or copy before the game starts from `chosen`.
pub(crate) fn prepared(game: &Game, chosen: &str) -> bool {
    !runs_from_a_copy(chosen) || kept_copy(game).is_some()
}

/// The folder the game runs in for what the player chose, unpacking a disc image or copying a
/// read-only folder first where that isn't done yet. The choice itself stays as it is.
pub(crate) fn playable_folder(game: &Game, chosen: &str, progress: &mut dyn FnMut(u64, u64)) -> Result<String, String> {
    if let Some(copy) = stand_in(game, chosen) {
        return Ok(copy);
    }
    let path = std::path::Path::new(chosen);
    if host::disc::is_image(path) {
        unpack_image(game, path, progress)
    } else {
        copy_read_only(game, chosen, progress)
    }
}

pub struct Game {
    pub title: &'static str,
    /// The release, from the generated repo's `VERSION` file, such as `0.5-beta`.
    pub version: &'static str,
    pub needs: &'static str,
    pub command: &'static str,
    /// Command-line switches, the guest address each sets to 1, and its label.
    pub switches: &'static [(&'static str, u32, &'static str)],
    /// The renderers the launcher offers, from `recompRenderers`: the game's own switch that
    /// picks each, and its label. The first is the default.
    pub renderers: &'static [(&'static str, &'static str)],
    /// The languages the launcher offers, from `recompLanguages`, the same way.
    pub languages: &'static [(&'static str, &'static str)],
    /// Mods with a row in the launcher. Mods not listed are always on.
    pub mods: &'static [ModRow],
    /// Mods' checks of the chosen folder and settings (`//! launcher-check:`),
    /// whose warnings the launcher shows.
    pub checks: &'static [LauncherCheck],
    pub modules: &'static [Module],
    pub table: &'static [(u32, GuestFn)],
    pub icon: &'static [u8],
    /// CD music files, from `recompMusic`: see `host::State::music`.
    pub music: &'static [(&'static str, u32, u32)],
    /// Registry strings the game expects from its installer, from
    /// `recompRegistry`: the key and name, and the text.
    pub registry: &'static [(&'static str, &'static str)],
    /// The volume label of the game's CD, from `recompCd`. With one, the game
    /// finds a CD drive D: with that label, which is the game folder.
    pub cd: &'static str,
    /// The launcher's look, from `launcherTheme` in port.json, as
    /// `name=value` pairs split by `;`: see `host::launcher::Theme`. Empty is
    /// the plain look.
    pub theme: &'static str,
}

/// A program with no console would otherwise end without a word, so a crash
/// goes into `<program>.log` and tells the player.
fn report_crashes(title: &'static str) {
    std::panic::set_hook(Box::new(move |information| {
        let text = format!("{title} stopped with an error:\n\n{information}");
        let backtrace = std::backtrace::Backtrace::force_capture();
        crate::runlog::line(&format!("\n{text}\n\nbacktrace:\n{backtrace}"));
        let text = match crate::runlog::path() {
            Some(path) => format!("{text}\n\nPlease send this file with your report:\n{}", path.display()),
            None => text,
        };
        if crate::runlog::automated() {
            eprintln!("{text}");
        } else {
            host::video::show_error(title, &text);
        }
    }));
}

#[cfg(test)]
mod crash_tests;
#[cfg(test)]
mod folder_tests;

/// Without a path, the game folder is `<program>-game` or `game` here or beside the
/// program, or else this folder or the program's own, for a build copied in with the game's
/// files.
pub(crate) fn default_folder(game: &Game) -> String {
    let program = std::env::current_exe().ok().and_then(|path| Some(path.parent()?.to_path_buf()));
    // With the XDG folders chosen, an unpacked disc is in the data folder.
    let bases = [Some(std::path::PathBuf::new()), program.clone(), host::launcher::files_folder()];
    let own = own_folder_name();
    let mut places: Vec<std::path::PathBuf> = bases.into_iter().flatten().flat_map(|base| [base.join(&own), base.join(PLAIN_FOLDER)]).collect();
    places.push(std::path::PathBuf::from("."));
    places.extend(program);
    let first_file = game.modules[0].file;
    let found = places.iter().map(|place| place.to_string_lossy().to_string()).find(|place| find_file(place, first_file).is_some());
    found.unwrap_or(own)
}

/// Checks the files the code was recompiled from, before anything starts.
pub(crate) fn check_files(game: &Game, folder: &str) -> Result<(), String> {
    let mut missing = Vec::new();
    let mut different = Vec::new();
    for module in game.modules {
        match find_file(folder, module.file) {
            None => missing.push(module.file),
            Some(path) => {
                let file = std::fs::read(&path).unwrap_or_default();
                let found: String = Sha256::digest(&file).iter().map(|byte| format!("{byte:02x}")).collect();
                log_hash(module, &path.display().to_string(), file.len(), &found);
                if found != module.sha256 {
                    different.push(module.file);
                }
            }
        }
    }
    if missing.is_empty() && different.is_empty() {
        return Ok(());
    }
    let absolute = std::fs::canonicalize(folder).map_or(folder.to_string(), |path| path.display().to_string());
    let mut text = format!("{} can't start, because of the files in this folder:\n{absolute}\n", game.title);
    if !missing.is_empty() {
        text.push_str(&format!("\nMissing: {}\n", missing.join(", ")));
    }
    if !different.is_empty() {
        text.push_str(&format!("\nFrom a different version: {}\n", different.join(", ")));
    }
    text.push_str(&format!(
        "\n{} needs {}.\n\nPut this program in the game's folder, or put the game's files in a folder named {} beside it, or start it with the folder as its argument.",
        game.title,
        game.needs,
        own_folder_name()
    ));
    Err(text)
}

fn find_file(folder: &str, name: &str) -> Option<std::path::PathBuf> {
    // A name may hold folders, such as `Z/WINZ.EXE` on a copy of a disc. Each
    // part is matched without regard to case.
    let mut path = std::path::PathBuf::from(folder);
    for part in name.split('/') {
        path = std::fs::read_dir(&path).ok()?.flatten().find(|entry| entry.file_name().to_string_lossy().eq_ignore_ascii_case(part)).map(|entry| entry.path())?;
    }
    Some(path)
}

fn load_images(modules: &[Module], folder: &str) -> Vec<(String, pe::Image)> {
    modules
        .iter()
        .map(|module| {
            let path = find_file(folder, module.file).unwrap_or_else(|| panic!("{} is missing from {folder}", module.file));
            let file = std::fs::read(path).expect("a game file can't be read");
            let mut image = pe::Image::parse(&file).expect("a game file isn't a 32-bit Windows program");
            image.rebase(module.base);
            // Other modules import it by its name alone, whatever folder it's in.
            (module.file.rsplit('/').next().unwrap_or(module.file).to_lowercase(), image)
        })
        .collect()
}

fn resolve(image: &pe::Image, others: &[(String, pe::Image)], cpu: &mut Cpu, known: &mut HashMap<String, u32>) {
    for import in &image.imports {
        let label = match &import.name {
            Some(name) => format!("{}!{name}", import.dll),
            None => format!("{}!#{}", import.dll, import.ordinal),
        };
        let export = others.iter().find(|(file, _)| *file == import.dll).and_then(|(_, other)| {
            other.exports.iter().find(|e| match &import.name {
                Some(name) => e.name.as_deref() == Some(name),
                None => e.ordinal == import.ordinal,
            })
        });
        let address = match export {
            Some(export) => export.address,
            None => *known.entry(label.clone()).or_insert_with(|| {
                let key = import.name.clone().unwrap_or_else(|| format!("#{}", import.ordinal));
                let function = host::find(&import.dll, &key);
                IMPORT_BASE + cpu.imports.push(Host { name: label.clone(), function }) as u32
            }),
        };
        cpu.w32(import.slot, address);
    }
}

fn start(game: &'static Game, folder: String, switches: Vec<bool>, mods: Vec<usize>, command: &'static str) {
    let table = game.table;
    let images = load_images(game.modules, &folder);
    let mut cpu = Cpu {
        eax: 0, ecx: 0, edx: 0, ebx: 0, esp: STACK_TOP - 0x100, ebp: 0, esi: 0, edi: 0,
        cf: false, zf: false, sf: false, of: false, df: false, parity: 1,
        fs_base: THREAD_BLOCK,
        st: [0.0; 8], top: 0, c0: false, c1: false, c2: false, c3: false, fpu_control: 0x27f,
        memory: crate::sys::reserve_memory(),
        functions: table.iter().copied().collect(),
        imports: crate::cpu::Imports::default(),
        host: Box::new(host::State::new(&folder)),
        trace: std::env::var_os("RECOMP_TRACE").is_some(),
        trace_filter: std::env::var("RECOMP_TRACE").ok().filter(|value| value != "1"),
        watched: HashMap::new(),
        watch_counts: HashMap::new(),
        profiling: false,
        hits: HashMap::new(),
        error_function: None,
    };
    let errors = cpu.host.script.steps.front().and_then(|step| step.strip_prefix("errors:").map(str::to_string));
    if let Some(address) = errors {
        cpu.host.script.steps.pop_front();
        cpu.error_function = u32::from_str_radix(&address, 16).ok();
        cpu.profiling = true;
    }
    // A script can name a DLL with a `watch:` first step, to log its exports.
    let watched = cpu.host.script.steps.front().and_then(|step| step.strip_prefix("watch:").map(str::to_string));
    if let Some(watched) = watched {
        cpu.host.script.steps.pop_front();
        for (name, image) in &images {
            if *name == watched.to_lowercase() {
                for export in &image.exports {
                    cpu.watched.insert(export.address, export.name.clone().unwrap_or_default());
                }
            }
        }
    }
    for (_, image) in &images {
        unsafe { std::ptr::copy_nonoverlapping(image.memory.as_ptr(), cpu.memory.add(image.base as usize), image.memory.len()) };
    }
    let mut known = HashMap::new();
    for (_, image) in &images {
        resolve(image, &images, &mut cpu, &mut known);
    }
    for ((_, address, _), on) in game.switches.iter().zip(switches) {
        if on {
            cpu.w32(*address, 1);
        }
    }
    cpu.w32(THREAD_BLOCK, 0xffff_ffff); // No exception handlers yet.
    cpu.w32(THREAD_BLOCK + 4, STACK_TOP);
    cpu.w32(THREAD_BLOCK + 8, STACK_TOP - STACK_SIZE);
    cpu.w32(THREAD_BLOCK + 0x18, THREAD_BLOCK);

    println!("{} modules loaded, {} functions, {} imports for the runtime", images.len(), table.len(), cpu.imports.len());
    if let Ok(path) = std::env::var("RECOMP_IMPORTS") {
        let _ = std::fs::write(path, cpu.imports.missing().join("\n"));
    }
    cpu.host.title = game.title;
    cpu.host.command = command;
    cpu.host.icon = game.icon;
    cpu.host.music = game.music;
    cpu.host.cd = game.cd;
    cpu.host.registry = host::registry::Registry::load(&cpu.host.folder, game.registry);
    cpu.host.mod_choices = game.mods.iter().zip(mods).map(|(row, chosen)| (row.file, chosen)).collect();
    let entry = images[0].1.entry;
    let order = start_order(&images);
    for (name, image) in images {
        cpu.host.modules.push(host::LoadedModule {
            name,
            base: image.base,
            entry: image.entry,
            exports: image.exports,
            started: !image.is_dll, // The program's entry point runs last, below.
        });
    }
    for name in order.iter().map(String::as_str).chain(STARTED_FIRST.iter().copied()) {
        if let Some(index) = cpu.host.modules.iter().position(|module| module.name == *name) {
            cpu.start_module(index);
        }
    }
    cpu.push(0); // Returning from here ends the game.
    cpu.call(entry);
    println!("the game's entry point returned");
}

/// The DLLs the program imports, directly or through another of the game's
/// DLLs, in the order Windows starts them: each after the DLLs it imports.
/// Dungeon Keeper 2's QMIXER.DLL has to start before the program, or its C
/// runtime has no thread-local storage when its threads start.
fn start_order(images: &[(String, pe::Image)]) -> Vec<String> {
    fn visit(name: &str, images: &[(String, pe::Image)], order: &mut Vec<String>, seen: &mut Vec<String>) {
        if seen.iter().any(|done| done == name) {
            return;
        }
        seen.push(name.to_string());
        let Some((_, image)) = images.iter().find(|(file, _)| file == name) else { return };
        let mut needed: Vec<&str> = image.imports.iter().map(|import| import.dll.as_str()).collect();
        needed.dedup();
        for dll in needed {
            visit(dll, images, order, seen);
        }
        if image.is_dll {
            order.push(name.to_string());
        }
    }
    let mut order = Vec::new();
    let mut seen = Vec::new();
    if let Some((program, _)) = images.first() {
        visit(program, images, &mut order, &mut seen);
    }
    order
}

/// What the player chose, on the command line or in the launcher.
pub struct Settings {
    pub folder: String,
    /// How many times 640x480 3D is drawn at, from 1 to 6.
    pub scale: u32,
    pub fullscreen: bool,
    /// Whether each picture waits for the display's refresh, so none is torn.
    pub vsync: bool,
    /// Whether Glide is drawn by the processor, only as `--drawing=processor` asks: the
    /// launcher has no choice of it and none is saved, so the graphics card draws wherever
    /// it can.
    pub processor: bool,
    /// Anisotropic filtering on the graphics card: 1 (off), 2, 4, 8 or 16.
    pub anisotropy: u32,
    /// Whether settings, `recomp.log` and unpacked discs go to the XDG folders (Linux).
    pub xdg: bool,
    /// Whether later starts go straight into the game, past the launcher.
    pub skip_launcher: bool,
    /// One for each of the game's switches.
    pub switches: Vec<bool>,
    /// An index into the game's renderers.
    pub renderer: usize,
    /// An index into the game's languages.
    pub language: usize,
    /// One for each of the game's mod rows: the chosen value's index (0 is Off).
    pub mods: Vec<usize>,
}

/// What a mod's launcher check is told: the chosen game folder, and the
/// chosen text language's label, such as `English` (empty for a game with
/// no language list).
pub struct Choices<'a> {
    pub folder: &'a std::path::Path,
    pub language: &'a str,
}

/// A mod's check of the launcher's choices: two short lines of warning, or
/// `None` when all is well.
pub type LauncherCheck = fn(&Choices) -> Option<[String; 2]>;

/// The first warning any of the game's checks gives for these settings.
pub fn check_choices(game: &Game, settings: &Settings) -> Option<[String; 2]> {
    let language = game.languages.get(settings.language).map_or("", |(_, label)| *label);
    // For a disc, the checks read its copy, once there is one.
    let folder = files_of(game, &settings.folder);
    let choices = Choices { folder: std::path::Path::new(&folder), language };
    game.checks.iter().find_map(|check| check(&choices))
}

/// A mod's row in the launcher: the file in `mods/`, its label, the values it
/// steps through (`Off`, `On` for an On/Off row), the index it starts with,
/// and whether it's on the launcher's advanced page.
pub struct ModRow {
    pub file: &'static str,
    pub label: &'static str,
    pub values: &'static [&'static str],
    pub default: usize,
    pub advanced: bool,
}

impl ModRow {
    /// A value's index, from its name (ignoring case) or its number.
    pub fn find(&self, value: &str) -> Option<usize> {
        let value = value.trim();
        self.values.iter().position(|name| name.eq_ignore_ascii_case(value)).or_else(|| value.parse().ok().filter(|&at| at < self.values.len()))
    }
}

/// The renderer or language named by a label or a switch, ignoring case.
pub fn find_choice(choices: &[(&str, &str)], name: &str) -> Option<usize> {
    choices.iter().position(|(switch, label)| label.eq_ignore_ascii_case(name) || switch.eq_ignore_ascii_case(name))
}

/// The game's command line, with the chosen renderer's and language's switches in place of
/// any others from those lists.
fn command_with_choices(game: &Game, settings: &Settings) -> String {
    let lists = [(game.renderers, settings.renderer), (game.languages, settings.language)];
    let listed = |word: &str| lists.iter().any(|(list, _)| list.iter().any(|(switch, _)| switch.eq_ignore_ascii_case(word)));
    let mut words: Vec<&str> = game.command.split_whitespace().filter(|word| !listed(word)).collect();
    for (list, index) in lists {
        if let Some((chosen, _)) = list.get(index) {
            words.push(chosen);
        }
    }
    words.join(" ")
}

pub const DEFAULT_SCALE: u32 = 3;
pub const DEFAULT_ANISOTROPY: u32 = 16;

/// The nearest offered anisotropy at or below `wanted`: 1 (off), 2, 4, 8 or 16.
pub fn anisotropy_step(wanted: u32) -> u32 {
    [16, 8, 4, 2].into_iter().find(|&step| wanted >= step).unwrap_or(1)
}

/// Reads `[folder] [--scale=N] [--fullscreen] [--vsync=on|off] [--drawing=processor|card] [--renderer=NAME] [--language=NAME]
/// [--mod-off=NAME] [--mod-on=NAME] [--mod=NAME:VALUE] [--play] [game switches]`. `--mod-off` picks a row's
/// first value and `--mod-on` its second; `--mod=` takes a value's name or number.
fn settings_from_arguments(game: &Game, arguments: &[String]) -> Settings {
    let has = |wanted: &str| arguments.iter().any(|argument| argument.eq_ignore_ascii_case(wanted));
    let scale = arguments.iter().find_map(|argument| argument.strip_prefix("--scale=")?.parse().ok());
    let scale = scale.or_else(|| std::env::var("RECOMP_SCALE").ok()?.parse().ok());
    Settings {
        folder: arguments.iter().find(|argument| !argument.starts_with("--")).cloned().unwrap_or_else(|| default_folder(game)),
        scale: scale.unwrap_or(DEFAULT_SCALE).clamp(1, 6),
        fullscreen: has("--fullscreen"),
        vsync: !has("--vsync=off"),
        processor: has("--drawing=processor"),
        anisotropy: arguments.iter().find_map(|argument| argument.strip_prefix("--anisotropy=")?.parse().ok()).map_or(DEFAULT_ANISOTROPY, anisotropy_step),
        xdg: host::launcher::xdg_on(),
        skip_launcher: false,
        switches: game.switches.iter().map(|(name, _, _)| has(name)).collect(),
        renderer: arguments.iter().find_map(|argument| find_choice(game.renderers, argument.strip_prefix("--renderer=")?)).unwrap_or(0),
        language: arguments.iter().find_map(|argument| find_choice(game.languages, argument.strip_prefix("--language=")?)).unwrap_or(0),
        mods: game.mods.iter().map(|row| mod_from_arguments(row, arguments).unwrap_or(row.default)).collect(),
    }
}

/// The value a command line chose for a mod row, if it named the row.
pub fn mod_from_arguments(row: &ModRow, arguments: &[String]) -> Option<usize> {
    let named = |prefix: &str| arguments.iter().any(|argument| argument.strip_prefix(prefix).is_some_and(|name| name.eq_ignore_ascii_case(row.file)));
    let chosen = arguments.iter().find_map(|argument| {
        let (file, value) = argument.strip_prefix("--mod=")?.split_once(':')?;
        file.eq_ignore_ascii_case(row.file).then(|| row.find(value)).flatten()
    });
    chosen.or(if named("--mod-off=") { Some(0) } else if named("--mod-on=") { Some(1) } else { None })
}

/// Runs the game on a thread with a host stack deep enough for its calls.
pub fn run(game: &'static Game) {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    host::launcher::choose_folders(game, &arguments);
    crate::runlog::start(game.title, game.version, || host::launcher::settings_folder(game));
    report_crashes(game.title);
    let mut settings = settings_from_arguments(game, &arguments);
    host::launcher::snapshot(game, &settings);
    // The port's keys as the player set them, with or without the launcher.
    host::launcher::load_hotkeys(game);
    if host::launcher::wanted(&arguments) {
        // The launcher guesses no folder: it shows the one saved last time, or none to choose.
        if !arguments.iter().any(|argument| !argument.starts_with("--")) {
            settings.folder = String::new();
        }
        // A player starts in fullscreen unless they chose a window before
        // (the saved setting wins) or asked for one with `--window`.
        settings.fullscreen = !arguments.iter().any(|argument| argument == "--window");
        if host::launcher::skipped(game, &arguments, &mut settings) {
            // Straight into the game with the saved settings.
        } else {
            match host::launcher::show(game, settings) {
                host::launcher::Outcome::Start(chosen) => settings = chosen,
                host::launcher::Outcome::Quit => std::process::exit(0),
                host::launcher::Outcome::Unavailable(unchanged) => settings = unchanged,
            }
        }
        // A disc image that was deleted, or a disc taken out again: the copy made from it
        // runs, and the saved choice stays.
        if let Some(copy) = stand_in(game, &settings.folder) {
            settings.folder = copy;
        }
    }
    // The graphics code reads these when the game opens its window.
    std::env::set_var("RECOMP_SCALE", settings.scale.to_string());
    if settings.fullscreen {
        std::env::set_var("RECOMP_FULLSCREEN", "1");
    }
    // Only ever set: the player's own RECOMP_NO_VSYNC wins, as it does for tests.
    if !settings.vsync {
        std::env::set_var("RECOMP_NO_VSYNC", "1");
    }
    if std::env::var_os("RECOMP_ANISOTROPY").is_none() {
        std::env::set_var("RECOMP_ANISOTROPY", settings.anisotropy.to_string());
    }
    // The player's own RECOMP_GLIDE wins, as it does for tests.
    if settings.processor && std::env::var_os("RECOMP_GLIDE").is_none() {
        std::env::set_var("RECOMP_GLIDE", "cpu");
    }
    let command: &'static str = Box::leak(command_with_choices(game, &settings).into_boxed_str());
    let Settings { mut folder, switches, mods, .. } = settings;
    // A mounted CD or DVD stands for its drive, unless the game runs from it as it is.
    if check_files(game, &folder).is_err() {
        if let Some(drive) = disc_drive(std::path::Path::new(&folder)) {
            folder = drive.display().to_string();
        }
    }
    // A folder that holds only a disc image stands for that image.
    if std::path::Path::new(&folder).is_dir() && check_files(game, &folder).is_err() {
        if let Some(image) = host::disc::image_in(std::path::Path::new(&folder)) {
            folder = image.display().to_string();
        }
    }
    // A disc image given on the command line, with no launcher to unpack it.
    if host::disc::is_image(std::path::Path::new(&folder)) {
        match unpack_image(game, std::path::Path::new(&folder), &mut |_, _| {}) {
            Ok(unpacked) => folder = unpacked,
            Err(problem) => {
                host::video::show_error(game.title, &format!("{} can't use this disc image:\n{folder}\n\n{problem}.\n\n{} needs {}.", game.title, game.title, game.needs));
                std::process::exit(1);
            }
        }
    }
    // A game on a disc, or anywhere else read-only, with no launcher to copy it.
    if check_files(game, &folder).is_ok() {
        match copy_read_only(game, &folder, &mut |_, _| {}) {
            Ok(copied) => folder = copied,
            Err(problem) => {
                host::video::show_error(game.title, &problem);
                std::process::exit(1);
            }
        }
    }
    crate::runlog::line(&format!("game folder: {folder}\ncommand: {command}"));
    if let Err(text) = check_files(game, &folder) {
        crate::runlog::line(&text);
        host::video::show_error(game.title, &text);
        std::process::exit(1);
    }
    #[cfg(target_os = "macos")]
    {
        start(game, folder, switches, mods, command);
    }

    #[cfg(not(target_os = "macos"))]
    {
        let thread = std::thread::Builder::new()
            .stack_size(HOST_STACK)
            .spawn(move || start(game, folder, switches, mods, command));
        if thread.expect("couldn't start the game's thread").join().is_err() {
            std::process::exit(1);
        }
    }
}
