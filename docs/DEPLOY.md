# Deploying the docs site on Vercel

The site is a static VitePress build. `docs/vercel.json` pins the framework and build settings relative to `docs/`, so importing the repository with **Root Directory = `docs`** needs no manual build settings.

## Exact steps (dashboard)

1. Push the repository (with this `docs/` folder) to GitHub; the steps work from `main` after the docs PR is merged, or from any branch via a preview deployment.
2. Sign in to Vercel and choose **Add New… → Project**.
3. Under **Import Git Repository**, select `KodeyThomas/milkybar` and click **Import**.
4. On the **Configure Project** screen, find **Root Directory** and click **Edit**; enter `docs` and select the `docs` directory. This is the only setting you need to change.
5. Confirm the build settings that Vercel reads from `docs/vercel.json` (they are filled in automatically; no typing required):
   - **Framework Preset:** VitePress (from `"framework": "vitepress"`)
   - **Install Command:** `npm ci`
   - **Build Command:** `npm run build`
   - **Output Directory:** `.vitepress/dist` (relative to `docs/`, i.e. `docs/.vitepress/dist` from the repo root)
6. Do not add environment variables; the build is fully static and offline-ready (no API keys, no server functions).
7. Click **Deploy**. Vercel runs `npm ci && npm run build` inside `docs/` and publishes `.vitepress/dist`.
8. After the first deploy, every push to `main` produces a production deployment and pull requests get preview URLs automatically. No rewrites, redirects or extra settings are required because VitePress emits `.html` files with matching links.

## Optional CLI deploy

```sh
cd docs
npx vercel --prod
```

When prompted, set the project root to the current `docs/` directory (or link the project once with `vercel link` and choose `docs` as the root). The same `vercel.json` is picked up.

## Local verification

```sh
cd docs
npm ci
npm run build
npm run preview
```

Open the printed local URL and check:

- `/how-it-works.html` renders all seven Mermaid diagrams (they are rendered client-side by the bundled Mermaid plugin, so JavaScript must be enabled; the built HTML contains the `Mermaid` components and the chunks are in `.vitepress/dist/assets`).
- `/index.html` shows syntax-highlighted `milkybar` code blocks using the custom TextMate grammar.
- `/examples/` pages show captured outputs; the root `scripts/check-docs.sh` verifies complete protocol blocks and captured outputs against the real `milkybar` binary.

If you prefer to configure the project manually instead of relying on `vercel.json`, the same three values are: Root Directory `docs`, Build Command `npm run build`, Output Directory `.vitepress/dist`; leave Install Command as `npm ci` (or `npm install`) and Framework Preset as VitePress.
