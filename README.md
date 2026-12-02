В большое поле ниже вставь любой текст (например, # GTA 6 Save & Stat Editor) и нажми зелёную кнопку Commit changes... -> Commit changes.
# GTA 6 Save & Stat Editor

Lightweight external save manager and live memory editor written in pure Rust (Win32 API) with zero FPS overhead.

## Features / Возможности
- **Save Manager:** Auto-detects save directory or lets you pick any custom folder (`Saves Folder...`) with persistent config.
- **Save Integrity Diff:** Automatically checks unchanged, modified, and new save slots (`SARC*`) on startup.
- **Backup & Rollback:** One-click full backup, restore from backup, AutoSave slot rollback, and temp crash-dump cleanup.
- **Live Memory Editor:** Edit Cash (safe cap `20,000`), Stash/Bank (`999,999,999`), Relationship & Skills (`1..4`), Muscle, Weight, Criminal Profile, Ammo, and Wanted level.
- **1s Auto-Capture & Freeze:** Background 1-second candidate filtering saved to `Profiles/offsets_id.ini`, plus Infinite Ammo and No Police freeze toggles.
- **Presets & Custom Profiles:** Built-in builds (`Default`, `Oligarch`, `Poor Runner`, `Silent Thief`) and a zero-initialized Custom Profile creator (`Profiles/custom.ini`).
- **Bilingual UI:** Instant English / Russian interface switch (`Lang: EN / RU`).

## Build from Source / Сборка
``````bat
cargo build --release
``````
The compiled binary will be located at `target\release\gta6_save_editor.exe`.
