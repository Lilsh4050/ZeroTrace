# GitHub + Deploy cheat-sheet

```bash
cd zerotrace
git init -b main        # skip if already a repo
git add .
git commit -m "ZeroTrace: digital trust and scam assessment (BUILD 2036)"
# create an EMPTY public repo on github.com first (no README), then:
git remote add origin https://github.com/<YOUR_USERNAME>/zerotrace.git
git push -u origin main
```
If GitHub asks for a password, use a Personal Access Token (Settings → Developer settings → Tokens) or GitHub Desktop / `gh auth login`.
