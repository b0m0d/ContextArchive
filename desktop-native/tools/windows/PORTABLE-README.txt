Context Archive — adaptive lossless archive utility (Windows x64)

Run ContextArchive.exe from this directory. ContextArchive.svg is the actual editable vector brand master used to derive the icon assets. Keep acompress.exe, the runtime DLLs and third-party notices together. The engine is the verified V9 RC1 build; the .acp format is unchanged. This candidate is intended for local use, not a public code-signed release.

Context Archive provides Fast, Balanced and High compression profiles; advanced options are available in Settings. Compress, inspect, test and restore archives through the native desktop. To open an archive from a command prompt:
    ContextArchive.exe --open "C:\folder\example.acp"
A positional .acp path is also accepted. Existing archive files and personal settings are preserved.

Use the V9-compatible Context Archive reader for ACP v9 archives. This is not a ZIP/7z reader. Archive contents should be independently verified after extraction if they are used as authoritative backups.

The Setup wizard is per-user. It uses a new version-scoped directory, refuses existing directories, and supports optional Desktop and Start menu shortcuts, optional launch, and opt-in Open With registration for .acp without changing the existing default application. The portable ZIP makes no shell integration changes. The app binaries are unsigned; Windows may display a SmartScreen warning. Do not disable Windows protection globally.
