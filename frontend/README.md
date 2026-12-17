# Days Until Hacked: web UI

A single-page Next.js app. It streams a scan from the backend and shows progress for each check, then the days estimate, the risk gauge, Claude's explanation and the list of findings.

## Run

Start the backend first (see `../backend/README.md`):

```bash
cd ../backend && .venv/bin/uvicorn scanner.api:app --host 127.0.0.1 --port 8000
```

Then the frontend:

```bash
npm install
npm run dev     # http://localhost:3000
```

The frontend calls `http://127.0.0.1:8000` by default. Set `NEXT_PUBLIC_API_URL` to change that. The backend's CORS settings only allow `localhost:3000` and `127.0.0.1:3000`.

## Files

- `src/lib/stream.ts`: POSTs to `/api/scan/stream` and parses the server-sent events (`start`, `module`, `report`, `ai`, `error`, `done`).
- `src/components/Scanner.tsx`: the form, the authorization checkbox, live progress and the scan state.
- `src/components/Results.tsx`: the days countdown, findings accordion and Claude panel.
- `src/components/ui.tsx`: severity badges, risk gauge and the count-up hook.
