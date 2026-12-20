import { lazy, Suspense } from "react";
import { Link, Routes, Route, useLocation } from "react-router-dom";
import { useAsync } from "./lib/hooks/useAsync";
import { dashboard, mock } from "./lib/api";
import { Skeleton } from "./components/ui/Skeleton";
import { ErrorState } from "./components/ui/ErrorState";
import { EmptyState } from "./components/ui/EmptyState";
const LiveRuns = lazy(() => import("./pages/LiveRuns"));
const Overview = lazy(() => import("./pages/Overview"));
const RunDetail = lazy(() => import("./pages/RunDetail"));
const Rules = lazy(() => import("./pages/Rules"));
const RuleDetail = lazy(() => import("./pages/RuleDetail"));
const Runs = lazy(() => import("./pages/Runs"));
const Releases = lazy(() => import("./pages/Releases"));
const Runners = lazy(() => import("./pages/Runners"));
const Evidence = lazy(() => import("./pages/Evidence"));
const SignIn = lazy(() => import("./pages/SignIn"));
const NotFound = lazy(() => import("./pages/NotFound"));
function Resource({ Page, resource }) {
  const { data, loading, error, reload } = useAsync(dashboard);
  if (loading) return <Skeleton />;
  if (error) return <ErrorState error={error} reload={reload} />;
  if (!data[resource]?.length)
    return (
      <EmptyState action={<button onClick={reload}>Refresh</button>}>
        No {resource} available.
      </EmptyState>
    );
  return <Page {...data} />;
}
export function Router() {
  const { pathname } = useLocation();
  if (!mock)
    return (
      <Suspense fallback={<Skeleton />}>
        <Routes key={pathname}>
          <Route path="/" element={<LiveRuns />} />
          <Route path="/runs" element={<LiveRuns />} />
          <Route path="/runs/:id" element={<LiveRuns />} />
          <Route path="/sign-in" element={<LiveRuns />} />
          <Route path="*" element={<EmptyState action={<Link to="/runs">View live runs</Link>}>This view has no live API integration yet.</EmptyState>} />
        </Routes>
      </Suspense>
    );
  return (
    <Suspense fallback={<Skeleton />}>
      <Routes key={pathname}>
        <Route
          path="/"
          element={<Resource Page={Overview} resource="releases" />}
        />
        <Route
          path="/runs/:id"
          element={<Resource Page={RunDetail} resource="runs" />}
        />
        <Route
          path="/rules"
          element={<Resource Page={Rules} resource="rules" />}
        />
        <Route
          path="/rules/:id"
          element={<Resource Page={RuleDetail} resource="rules" />}
        />
        <Route
          path="/runs"
          element={<Resource Page={Runs} resource="runs" />}
        />
        <Route
          path="/releases"
          element={<Resource Page={Releases} resource="releases" />}
        />
        <Route
          path="/runners"
          element={<Resource Page={Runners} resource="runners" />}
        />
        <Route
          path="/evidence"
          element={<Resource Page={Evidence} resource="evidence" />}
        />
        <Route path="/sign-in" element={<SignIn />} />
        <Route path="*" element={<NotFound />} />
      </Routes>
    </Suspense>
  );
}
