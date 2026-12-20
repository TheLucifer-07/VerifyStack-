# VerifyStack dashboard

Use Node 22.12+ and npm. From frontend run `npm ci`, then `npm run dev`. Open the local address printed by Vite. The default is VITE_USE_MOCK=true. Set VITE_USE_MOCK=false and VITE_API_BASE_URL to your public API origin in the environment and restart Vite to exercise the disconnected live adapter. This does not make requests until W07.1 defines response contracts. Never put credentials in Vite settings.

Sample sign-in accepts any syntactically valid placeholder email and eight or more placeholder characters. No authentication or session is created. No run is submitted. Each page refresh resets the sample clock. The sample gate checks the newest hosted run for each of four required rules. A missing check blocks. Labels for release, runner, source and short run IDs are UI fixtures, not wire fields. Do not use these results for promotion. The live service must supply eligibility, freshness and binding. The sample hash implementation handles the restricted integer and ASCII-key rule fixtures only.

## Checks

Run `npm run lint` and `npm run build`. With the dev server running and Chrome installed, set DASHBOARD_ORIGIN to the local origin and run `node dashboard.mjs`. This checks page widths, automated accessibility, keyboard navigation and filters.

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

