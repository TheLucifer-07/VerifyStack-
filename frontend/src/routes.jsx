import { lazy, Suspense } from "react";
import { Link, Routes, Route, useLocation } from "react-router-dom";
import { useAsync } from "./lib/hooks/useAsync";
import { dashboard, mock } from "./lib/api";
import { refreshProjects, useAuth } from "./lib/auth";
import { Skeleton } from "./components/ui/Skeleton";
import { ErrorState } from "./components/ui/ErrorState";
import { EmptyState } from "./components/ui/EmptyState";
import { Card } from "./components/ui/Card";
import { PageHeader } from "./components/layout/PageHeader";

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

function LiveGate({ children }) {
  const auth = useAuth();
  const { pathname, search } = useLocation();

  if (!auth.isAuthenticated) {
    return (
      <>
        <PageHeader
          title="Sign in required"
          subtitle="Connect to the VerifyStack control API to view live verification data"
        />
        <Card className="grid">
          {auth.authError && <div role="alert">{auth.authError}</div>}
          <p>
            Live mode is active. Sign in with a local operator session or a
            short-lived Cognito / CI bearer token. Session credentials are kept
            strictly in memory.
          </p>
          <div className="row">
            <Link
              className="primary"
              to="/sign-in"
              state={{ from: pathname + search }}
            >
              Sign in to workspace →
            </Link>
          </div>
        </Card>
      </>
    );
  }

  if (auth.loadingProjects) return <Skeleton />;
  if (auth.projectsError) {
    return (
      <ErrorState
        error={auth.projectsError}
        reload={() => refreshProjects()}
      />
    );
  }
  if (!auth.activeProjectId) {
    return (
      <EmptyState
        action={
          <button onClick={() => refreshProjects()}>Refresh projects</button>
        }
      >
        No authorized projects are available for this account.
      </EmptyState>
    );
  }

  return children;
}

export function Router() {
  const { pathname } = useLocation();

  if (!mock) {
    return (
      <Suspense fallback={<Skeleton />}>
        <Routes key={pathname}>
          <Route
            path="/"
            element={
              <LiveGate>
                <Overview />
              </LiveGate>
            }
          />
          <Route
            path="/runs"
            element={
              <LiveGate>
                <Runs />
              </LiveGate>
            }
          />
          <Route
            path="/runs/:id"
            element={
              <LiveGate>
                <RunDetail />
              </LiveGate>
            }
          />
          <Route
            path="/rules"
            element={
              <LiveGate>
                <Rules />
              </LiveGate>
            }
          />
          <Route
            path="/rules/:id"
            element={
              <LiveGate>
                <RuleDetail />
              </LiveGate>
            }
          />
          <Route
            path="/releases"
            element={
              <LiveGate>
                <Releases />
              </LiveGate>
            }
          />
          <Route
            path="/runners"
            element={
              <LiveGate>
                <Runners />
              </LiveGate>
            }
          />
          <Route
            path="/evidence"
            element={
              <LiveGate>
                <Evidence />
              </LiveGate>
            }
          />
          <Route path="/sign-in" element={<SignIn />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </Suspense>
    );
  }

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
