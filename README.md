# ESTUDO PCMG — Inspetor FOX

## Deploy (GitHub Pages)
1. Suba este projeto inteiro (sem `node_modules`/`dist`) na branch `main`.
2. Settings → Pages → Source: **GitHub Actions**.
3. O workflow `.github/workflows/deploy.yml` faz o build e publica em
   https://jelusoperes-eng.github.io/estudoinspetorfox/

## Backend (login, ranking, Inspetor FOX/Gemini)
O GitHub Pages só serve arquivos estáticos. `server.ts` precisa rodar em outro lugar
(Render, Railway, Cloud Run...) com `GEMINI_API_KEY` e `CORS_ORIGIN` configurados.
Depois, crie a variável `VITE_API_BASE_URL` no GitHub (Settings → Secrets and variables → Actions → Variables).

## Rodar local
`npm install` e `npm run dev` (precisa de `.env.local` com `GEMINI_API_KEY`).
