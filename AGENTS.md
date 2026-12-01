# Notes for agents

Read CLAUDE.md in this folder too: it holds the repo rules for every agent.

## MonClub changelog (owner rule, 2026-10-30)

After the owner accepts a finished feature or fix, ask: "Add this to the MonClub changelog?" On yes, follow
`monclub_backend/docs/changelog-tracking/README.md`. In short: draft the FR + EN entry, give the owner a Claude
Design prompt to check it, then append it to the dashboard `src/sections/changelog/data/changelog-entries.ts` with
the next `seq` and `added: '<today>'` (Access items also in `tauri-ui/src/whats-new/access-changelog.ts`), and
write `docs/changelog-tracking/changelog_<slug>_<date>.md` in the backend repo. Every entry starts pending: gyms see
it only after the owner publishes it in the dashboard (Administration › Nouveautés, `/admin/changelog`), which also
sets the date gyms see. Never publish for the owner and never stamp dates at deploy. In a background build started from a plan, do not ask and do not add entries: the
reviewer does it after the review. Wigo items (product `wigo`) only once that Wigo version is live in the App Store / Play Store.
