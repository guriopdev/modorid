---
phase: 0
plan: 1
wave: 1
depends_on: []
files_modified:
  - .gitignore
  - .github/workflows/.gitkeep
  - android-app/.gitkeep
  - mirror-helper/.gitkeep
  - desktop-app/.gitkeep
  - docs/BLUEPRINT.md
autonomous: true
gap_closure: false
must_haves:
  truths:
    - "Execution runs on dedicated feature branch feat/level-0-protocol-spec created off main (CON-05); main is untouched until Level 0 verification passes"
    - "All six monorepo directories (.github/workflows/, docs/, protocol-spec/, android-app/, mirror-helper/, desktop-app/) exist in the repository layout (REQ-01)"
    - "Secret files (*.jks, *.keystore, *.pem, *.key, .env, local.properties, google-services.json) and build artifacts are excluded by .gitignore (REQ-01, CON-01)"
    - "docs/BLUEPRINT.md is an exact, byte-identical copy of android-mirroring-blueprint.md without breaking existing .gsd/ links"
  artifacts:
    - ".gitignore"
    - ".github/workflows/.gitkeep"
    - "android-app/.gitkeep"
    - "mirror-helper/.gitkeep"
    - "desktop-app/.gitkeep"
    - "docs/BLUEPRINT.md"
---

# Plan 0.1: Monorepo Skeleton, Secret-Safe `.gitignore`, and Blueprint Mirror

## Objective
Prepare the dedicated `feat/level-0-protocol-spec` branch off `main`, scaffold the Modorid monorepo directory layout, add the secret-safe `.gitignore` derived from Blueprint §4, and copy `android-mirroring-blueprint.md` to `docs/BLUEPRINT.md`. This establishes the clean, secret-safe foundation required before Wave 2 plans author protocol schemas and security documentation in parallel.

## Context
Load these files for context:
- `.gsd/SPEC.md`
- `.gsd/REQUIREMENTS.md` (`REQ-01`, `CON-05`)
- `.gsd/STATE.md` (note: current repo branch during planning was `docs/project-plan` off `main @ a66f504`; `android-mirroring-blueprint.md` is currently untracked in repo root)
- `android-mirroring-blueprint.md` (§3 Monorepo Layout, §4 Git Workflow & Branching Rules)
- `.gemini/GEMINI.md` (Project Git Workflow)

## Tasks

<task type="auto">
  <name>Prepare feature branch and scaffold monorepo skeleton directories</name>
  <files>
    .github/workflows/.gitkeep
    android-app/.gitkeep
    mirror-helper/.gitkeep
    desktop-app/.gitkeep
  </files>
  <action>
    Ensure work occurs on branch `feat/level-0-protocol-spec` off `main`, then create the six monorepo directories defined in Blueprint §3.

    Steps:
    1. Check the active Git branch with `git branch --show-current`.
       - If already on `feat/level-0-protocol-spec`, stay on it.
       - If NOT on `feat/level-0-protocol-spec`, check whether `docs/project-plan` exists and whether it is already an ancestor of `main` (`git merge-base --is-ancestor docs/project-plan main`).
         - If `docs/project-plan` exists and is NOT yet merged into `main`, STOP and report that `docs/project-plan` must be merged into `main` first (per `STATE.md` Next Steps #4) so `.gsd/` planning artifacts are not lost when branching off `main`.
         - Otherwise, if `feat/level-0-protocol-spec` does not exist yet, create it from `main`: `git checkout -b feat/level-0-protocol-spec main`. If it already exists, check it out: `git checkout feat/level-0-protocol-spec`.
       - Confirm `.gsd/SPEC.md` is still readable after branch check/switch (untracked `android-mirroring-blueprint.md` in repo root will carry over untouched and will not block checkout).
    2. Create all six skeleton directories (idempotent):
       - `.github/workflows`
       - `docs`
       - `protocol-spec`
       - `android-app`
       - `mirror-helper`
       - `desktop-app`
    3. Create empty `.gitkeep` files ONLY in the four directories that will remain empty after Phase 0:
       - `.github/workflows/.gitkeep`
       - `android-app/.gitkeep`
       - `mirror-helper/.gitkeep`
       - `desktop-app/.gitkeep`

    AVOID: Merging anything into `main` during Phase 0 execution — `CON-05` prohibits merging to `main` until all Level 0 checks pass.
    AVOID: Creating `.gitkeep` inside `docs/` or `protocol-spec/` because Plans 0.1, 0.2, and 0.3 populate those directories directly.
    AVOID: Modifying `README.md` (first-run onboarding belongs to Phase 5 / `REQ-15`).
    USE: Windows PowerShell 5.1 cmdlets (`New-Item -ItemType Directory -Force`) — never `mkdir -p` or `&&`/`||` chaining.
  </action>
  <verify>
    $branch = (git branch --show-current).Trim()
    if ($branch -ne "feat/level-0-protocol-spec") { throw "Expected branch feat/level-0-protocol-spec, got: $branch" }
    if (-not (Test-Path ".gsd/SPEC.md")) { throw "Missing .gsd/SPEC.md after branch setup" }
    $dirs = @(".github/workflows", "docs", "protocol-spec", "android-app", "mirror-helper", "desktop-app")
    foreach ($d in $dirs) { if (-not (Test-Path $d -PathType Container)) { throw "Missing dir: $d" } }
    $keeps = @(".github/workflows/.gitkeep", "android-app/.gitkeep", "mirror-helper/.gitkeep", "desktop-app/.gitkeep")
    foreach ($k in $keeps) { if (-not (Test-Path $k -PathType Leaf)) { throw "Missing .gitkeep: $k" } }
    if (Test-Path "docs/.gitkeep") { throw "Unexpected docs/.gitkeep" }
    if (Test-Path "protocol-spec/.gitkeep") { throw "Unexpected protocol-spec/.gitkeep" }
    Write-Output "OK: branch=$branch and monorepo skeleton verified"
  </verify>
  <done>
    Active branch is `feat/level-0-protocol-spec` (with `.gsd/SPEC.md` intact), all 6 monorepo directories exist, and `.gitkeep` exists solely in `.github/workflows/`, `android-app/`, `mirror-helper/`, and `desktop-app/`.
  </done>
</task>

<task type="auto">
  <name>Create secret-safe `.gitignore` and copy blueprint to `docs/BLUEPRINT.md`</name>
  <files>
    .gitignore
    docs/BLUEPRINT.md
  </files>
  <action>
    Create the root `.gitignore` from Blueprint §4 (plus Python/temp-binary safety patterns for Phase 0 verification) and copy `android-mirroring-blueprint.md` to `docs/BLUEPRINT.md`.

    Steps:
    1. Write `.gitignore` (UTF-8, LF or CRLF consistent with repo) containing these exact groups:
       - `# OS & Editors`: `.DS_Store`, `Thumbs.db`, `.idea/`, `.vscode/`
       - `# Secrets & Keys (NEVER commit)`: `*.jks`, `*.keystore`, `*.pem`, `*.key`, `.env`, `.env.*`, `local.properties`, `google-services.json`
       - `# Android / Gradle`: `android-app/build/`, `android-app/.gradle/`, `mirror-helper/build/`, `*.apk`, `*.aab`
       - `# Rust / Tauri`: `desktop-app/src-tauri/target/`, `desktop-app/node_modules/`, `desktop-app/dist/`
       - `# Tooling & Temp Verification Artifacts`: `__pycache__/`, `*.pyc`, `.tools/`, `*.bin`
    2. Copy `android-mirroring-blueprint.md` to `docs/BLUEPRINT.md` using `Copy-Item -LiteralPath "android-mirroring-blueprint.md" -Destination "docs/BLUEPRINT.md" -Force`.
    3. Verify both files share the identical SHA-256 hash.
    4. Stage Plan 0.1 files only (`git add .gitignore .github/workflows/.gitkeep android-app/.gitkeep mirror-helper/.gitkeep desktop-app/.gitkeep docs/BLUEPRINT.md`) — do NOT stage `android-mirroring-blueprint.md` unless requested, and do NOT commit secrets. Note: commit with Conventional Commit `chore(repo): scaffold monorepo layout, gitignore, and blueprint` after verifying (or leave clean for wave commit per executor protocol).

    AVOID: Deleting or moving `android-mirroring-blueprint.md` out of the repo root because `.gsd/SPEC.md`, `.gsd/REQUIREMENTS.md`, `.gsd/ROADMAP.md`, and `.gsd/STATE.md` link directly to `../android-mirroring-blueprint.md`.
    AVOID: Leaving `*.bin` unignored, because `flatc` binary fixtures should never accidentally be committed if generated in the working tree.
    AVOID: Adding `.env.example` or any dummy key files in this task.
    AVOID: Running `git add -A` or `git add .` — stage only the explicit Plan 0.1 files so `android-mirroring-blueprint.md` stays untouched/untracked.
    USE: `Copy-Item` (not manual retyping) so `docs/BLUEPRINT.md` is byte-identical to the source blueprint.
  </action>
  <verify>
    if (-not (Test-Path ".gitignore" -PathType Leaf)) { throw "Missing .gitignore" }
    $gi = Get-Content ".gitignore" -Raw
    $required = @(
      ".DS_Store", "Thumbs.db", ".idea/", ".vscode/",
      "*.jks", "*.keystore", "*.pem", "*.key", ".env", "local.properties", "google-services.json",
      "android-app/build/", "android-app/.gradle/", "mirror-helper/build/", "*.apk", "*.aab",
      "desktop-app/src-tauri/target/", "desktop-app/node_modules/", "desktop-app/dist/",
      "__pycache__/", "*.pyc", ".tools/", "*.bin"
    )
    foreach ($p in $required) {
      if ($gi -notmatch [regex]::Escape($p)) { throw "Missing .gitignore pattern: $p" }
    }
    $secretSamples = @("release.jks", "debug.keystore", "server.pem", "private.key", ".env", ".env.local", "local.properties", "google-services.json", "app.apk", "test.bin")
    foreach ($s in $secretSamples) {
      git check-ignore -q $s
      if ($LASTEXITCODE -ne 0) { throw "git check-ignore failed for secret/artifact: $s" }
    }
    $trackedSecrets = git ls-files | Where-Object { $_ -match "\.(jks|keystore|pem|key)$|(^|/)\.env($|\.)|google-services\.json|local\.properties" }
    if ($trackedSecrets) { throw "Tracked secret files detected: $($trackedSecrets -join ', ')" }
    $srcHash = (Get-FileHash "android-mirroring-blueprint.md" -Algorithm SHA256).Hash
    $dstHash = (Get-FileHash "docs/BLUEPRINT.md" -Algorithm SHA256).Hash
    if ($srcHash -ne $dstHash) { throw "Hash mismatch: src=$srcHash dst=$dstHash" }
    Write-Output "OK: .gitignore verified via git check-ignore; docs/BLUEPRINT.md SHA256=$dstHash"
  </verify>
  <done>
    `.gitignore` contains all Blueprint §4 patterns plus tooling ignores and passes `git check-ignore -q` for all secret/artifact samples; `docs/BLUEPRINT.md` matches `android-mirroring-blueprint.md` SHA-256 identically while leaving the root source file intact.
  </done>
</task>

## Must-Haves
After all tasks complete, verify:
- [ ] Active branch is `feat/level-0-protocol-spec` off `main` (not committed directly to `main`, `CON-05`)
- [ ] All 6 monorepo directories exist (`.github/workflows/`, `docs/`, `protocol-spec/`, `android-app/`, `mirror-helper/`, `desktop-app/`) (`REQ-01`)
- [ ] `.gitignore` actively ignores `*.jks`, `*.keystore`, `*.pem`, `*.key`, `.env`, `local.properties`, `google-services.json`, `*.apk`, and build directories (`REQ-01`)
- [ ] `docs/BLUEPRINT.md` is byte-identical to `android-mirroring-blueprint.md`

## Success Criteria
- [ ] All tasks verified passing with zero PowerShell errors
- [ ] Must-haves confirmed
- [ ] Zero secret files staged or tracked in Git (`git status --short` clean of secrets)
