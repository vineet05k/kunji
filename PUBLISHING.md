# Publishing and editing the website

## Publish it

1. On GitHub, create a **public** repository named `kunji`.
2. Choose "uploading an existing file". Drag in everything inside this folder, not the folder itself. Commit.
3. Open Settings, then Pages. Under "Deploy from a branch", pick `main` and `/ (root)`. Save.
4. After a minute or two, open https://vineet05k.github.io/kunji/

Names that start with a dot (`.github`, `.nojekyll`) are hidden on some computers. On a Mac, press Command, Shift and
the full stop key to show them. The website works without them, but the automatic tests need `.github`.

Everything in a public repository can be read by anyone. Never add customer names, reports or keys.

## Change it

| To change | Edit |
| --- | --- |
| Status notice at the top | The block marked STATUS NOTICE in every .html file |
| Your photo | Save it as `assets/vineet.jpg`, then follow the note in `team.html` |
| Team members | Copy the "person" section in `team.html`. Add people only with their consent |
| Email address | Every .html file, `README.md` and `SECURITY.md` |
| Colours | The `:root` lines of `assets/style.css` |
| Website address | `og:image` in every .html file, and the `base` line in `404.html` |
