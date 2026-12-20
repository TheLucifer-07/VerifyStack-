# VerifyStack dashboard

The React and Vite dashboard uses synthetic verification records by default. It runs independently of the API, database and runner. **Use placeholder credentials only.** Sample sign-in creates no authenticated session. **Run verification** opens an explanation and submits no job.

## Run locally

From the repository root, use Node.js 22.12+ and npm.

```sh
cd frontend
npm ci
npm run dev
```

Open the local URL printed by Vite. Refreshing the page resets the sample clock. The theme control switches between light and dark mode and saves your preference in this browser.

## Walk through a failed check

1. On the [dashboard](src/pages/Overview.jsx), select **Verification Failed** in Recent Activity. Inspect the expected and observed responses in the five-probe timeline.
2. Open **Verifications** (`/runs`) and filter by **FAIL**. Use the run ID to reopen its detail page. Press Ctrl+K or Command+K to focus the top search field.
3. In **Rules** (`/rules`), open the corresponding rule to compare the JSON contract, rule hash and run history.
4. In **Evidence** (`/evidence`), select the same run to inspect the redacted sample record. The rule hash identifies the contract. The sample evidence is unsigned.
5. In **Releases** (`/releases`), compare the blocked release with earlier candidates. **Runners** (`/runners`) shows sample worker states and heartbeat times.

## Read the dashboard

| Display | Meaning |
| --- | --- |
| Total Verifications | Runs with a valid completion timestamp |
| Success Rate | Passed runs divided by completed runs, including local runs |
| Verification Rules | Number of rules in the sample workspace |
| Avg. Runtime | Mean of valid, nonnegative completion times minus start times, in seconds |
| Verification Overview | Six UTC buckets ending with the latest completion bucket. Select 15, 30 or 60 minutes per bucket. |
| Security Posture | Passing hosted checks divided by reported hosted outcomes for the latest release |

The ring excludes missing outcomes. The [sample release gate](src/lib/format.js) requires a hosted pass for every required rule. Missing results and all non-pass outcomes block the gate. A local pass can contribute to the dashboard success rate but cannot satisfy a hosted check. Never use this preview for promotion.

## Interface and motion

The responsive layout uses a collapsible sidebar on desktop and a navigation drawer on small screens. Text and icons accompany status colors. The [dashboard](src/components/domain/Dashboard.jsx) draws chart paths, reveals points and fills the progress ring using the displayed records. Changing the interval redraws the chart with the new buckets.

[Shared motion styles](src/styles/motion.css) control entrances, table rows, focus feedback and loading placeholders. [Motion helpers](src/components/ui/Motion.jsx) use Framer Motion for counters and the sliding sidebar and filter highlights. Enable reduced motion in the operating system to skip nonessential movement and see final values immediately.

The [glass theme](src/styles/glass.css) pairs frosted navigation and controls with nearly opaque tables for readability. The dashboard gives the chart more space on wide screens and stacks the analytics panels on phones. Compare the [desktop](../docs/images/dashboard.png), [dark](../docs/images/dashboard-dark.png) and [mobile](../docs/images/dashboard-mobile.png) views.

The **Run verification** button uses [React Bits Magnet](https://reactbits.dev/animations/magnet). Its [local implementation](src/components/ui/Magnet.jsx) includes the upstream notice. Vite also copies the [license](public/react-bits-license.txt) to the build output. Metric and rule cards use a local adaptation of the [Spotlight Card](https://reactbits.dev/components/spotlight-card) interaction.

### Explore the interactions

| Where | What to try | What to expect |
| --- | --- | --- |
| Verification Overview | Tab to the chart, then use Left or Right. Home and End jump to the first and last buckets. | The guide and tooltip follow the selected UTC bucket. Moving the pointer over a point also shows its count. |
| Dashboard | Move the mouse across the hero and hover over a metric or the posture ring. | The light follows the pointer, the sparkline redraws and the ring enlarges slightly. The displayed results stay the same. |
| Metric and rule cards | Move the pointer across a card. | A highlight follows the pointer along the surface and edge. |
| Run verification | Approach the button with the mouse, then open the dialog. | The button moves a few pixels and settles when the dialog opens. Keyboard focus, touch and reduced motion keep the button stationary. |
| Verifications | Select a column heading twice, then choose a verdict filter. | Rows move to their new sort positions. The highlight follows the active filter. |
| Evidence and Rules | Switch evidence records or expand raw observations on a run. Try **Copy hash** or **Copy JSON**. | The preview transitions to the selected record. A checkmark appears only after a successful copy. If the browser blocks clipboard access, the message reads **Copy unavailable**. |
| Back navigation | Filter **Verifications** by **FAIL**, open a run, then select the arrow beside the title or focus it and press Enter. | The filtered list reopens with **FAIL** still selected. |
| Direct links | Open a run or rule detail URL in a new tab and select **Back**. | The corresponding list opens. Other pages with the shared Back button return to the dashboard when there is no earlier in-app entry. |
| Mobile navigation | Open the menu and press Escape. | The drawer slides in and closes without changing the current route. |

## Live run history

The dashboard uses sample data by default. To use the PostgreSQL-backed public API in development, copy [`.env.example`](.env.example) to the ignored `frontend/.env.local`, set the values below, and restart Vite.

```dotenv
VITE_USE_MOCK=false
VITE_API_BASE_URL=http://127.0.0.1:8080
VITE_PROJECT_ID=your-authorized-project-uuid
```

Use the origin of a serving PostgreSQL-backed public router. The current `vs-api` binary validates configuration and exits. It does not start that router. Vite proxies only the project run list and individual run detail paths under `/verify-api`. Deployments must configure the same paths on their own same-origin proxy, forwarding to the public API. Keep credentials out of Vite settings and use HTTPS for remote connections.

Open the live workspace and enter a short-lived Cognito access token for your project. The token stays in memory until you reload or disconnect. The API remains responsible for authorization. Live mode supports paginated history and individual run details, including returned observations and evidence. Run submission, interactive sign-in, rule inventory, release gates and runner inventory are still pending in live mode. The sample dashboard remains independent of the API.

## Checks

Keep the dev server running. In a second terminal inside `frontend/`, use the actual Vite origin and an installed Google Chrome browser.

```sh
npm run lint
npm run build
DASHBOARD_ORIGIN=http://localhost:5173 node dashboard.mjs
```

The [browser suite](dashboard.mjs) exercises ten routes at 1440, 768 and 360 pixels, checks horizontal overflow, runs automated accessibility checks in both themes at desktop and phone widths, and tests keyboard navigation, probe details and verdict filters. It runs with reduced motion. For a manual comparison, try the interactions above with normal motion and again with reduced motion enabled. Confirm that chart selection, sorting, filtering and clipboard feedback still work in both modes.

## Component examples

Import each named component from its corresponding file under src/components. Each line is a separate JSX example.

```jsx
<Button loading={saving}>Continue</Button>
<Card delay={1}>Summary</Card>
<DataTable columns={[['Rule', r => r.rule_key]]} rows={rules} />
<FilterChips items={verdicts} value={filter} onChange={setFilter} />
<EmptyState>No runs yet.</EmptyState>
<ErrorState error={error} reload={reload} />
<Skeleton />
<Toast message="Copied" />
<Modal title="Details" close={close}>Content</Modal>
<Drawer close={close} />
<Tabs items={views} value={current} onChange={select} />
<DisabledFeature>Export</DisabledFeature>
<ThemeToggle />
<TopBar open={openDrawer} />
<Sidebar small={false} toggle={collapse} />
<PageHeader title="Runs" subtitle="Verification history" />
<VerdictBadge verdict="FAIL" size="large" />
<ReleaseGateCard status="Blocked" counts={[2,1,1,0]} explanation="TI-001 failed. TI-003 was inconclusive." />
<ProbeTimeline probes={run.observations} />
<ReasonCodeChip>{run.reason}</ReasonCodeChip>
<ProvenanceBadge source="local" />
<HashChip hash={run.rule_sha256} />
<JsonViewer value={rule} />
<StatCard label="Passed" value={2} verdict="PASS" />
<RunnerStatusDot state="Healthy" />
```
