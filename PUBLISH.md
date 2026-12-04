# Publishing to GitHub

Two ways to publish under `DL508/k12-shield-agents`. **Option A is all in the browser** (no command line).
The repo already contains everything GitHub needs (`README.md`, `LICENSE`, `.gitignore`, CI), and the badges
and Actions in the README light up automatically once it's pushed.

---

## Option A — Browser upload (no command line)

### 1. Create the empty repository
Sign in to github.com as **DL508** → click **+** (top right) → **New repository**.
- **Repository name:** `k12-shield-agents`
- **Description:** `Open-source, self-hosted, privacy-first security monitoring for K-12 schools. Defensive only.`
- **Public**, and leave **"Add a README / .gitignore / license" unchecked** (this project already has them).
- Click **Create repository**.

### 2. Open the upload page
On the new empty repo's page, click **uploading an existing file** (the link in the quick-setup box), or go to
`https://github.com/DL508/k12-shield-agents/upload/main`.

### 3. Drag the project in
- On your computer, **unzip** `k12-shield-agents.tar` (or the `.zip`) so you have the project folder.
- Open that folder, **select everything inside it** (not the folder itself — select the files and subfolders
  *within* `k12-shield-agents/`), and **drag them onto the GitHub upload page**.
- GitHub preserves the subfolders (`src/`, `tests/`, `assets/`, `docs/`, `kit/`, `.github/`). Wait for all
  files to finish uploading (the images and `assets/` may take a moment).

> **Browser-upload notes:** GitHub's uploader skips **empty** folders — that's fine here, because the runtime
> folders (`data/`, `state/`, `inbox/`, `secrets/`) are created automatically the first time you run the tool
> and are intentionally excluded by `.gitignore`. If a very large drag stalls, upload in two batches (e.g.
> `src/` first, then the rest). Never upload a `collect.toml`, a `.env`, or anything in `secrets/` — they hold
> credentials and are git-ignored for a reason.

### 4. Commit
At the bottom of the page, in **Commit changes**, type a message like
`K-12 Shield Agents 1.4.0 — initial release`, keep **"Commit directly to the main branch"**, and click
**Commit changes**.

### 5. Fill in the About box
Back on the repo home page, click the ⚙️ next to **About** (right side) and set:
- **Description:** the one-liner from step 1.
- **Topics:** `k12`, `education`, `security`, `blue-team`, `siem`, `self-hosted`, `python`, `cybersecurity`,
  `student-privacy`.
- Leave **Issues** on.

### 6. Tag a release (lights up the Release badge)
Repo page → **Releases** (right side) → **Create a new release** → **Choose a tag** → type `v1.4.0` → **Create
new tag** → paste the top of `CHANGELOG.md` as the notes → **Publish release**.

That's it. Anyone can now open the repo, read the `README.md`, and download it. The CI badge turns green after
Actions runs the test suite on your first push.

---

## Option B — Command line (appendix)

If you prefer git:

```bash
cd k12-shield-agents
git init
git add .
git commit -m "K-12 Shield Agents 1.4.0 — initial release"
git branch -M main
git remote add origin https://github.com/DL508/k12-shield-agents.git
git push -u origin main
git tag -a v1.4.0 -m "Initial release" && git push origin v1.4.0
```

`.gitignore` already keeps secrets and runtime data out of the commit — run `git status` before pushing to
confirm none of `collect.toml`, `*.env`, `secrets/`, `data/`, or `state/` appear.

---

## After publishing — let people verify it
Point readers at **`TESTING.md`**: they can run `python verify.py` from the project root and get a PASS/FAIL
table matching `test-results.txt`. CI runs the same checks on every push.
