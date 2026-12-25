import { Component, type ReactNode } from 'react';

/** Without this, one render error leaves an empty page. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <main className="pad" role="alert">
        <h1>This page could not be shown</h1>
        <p>Your data is safe. Reload the page; if it happens again, report it with the browser console output.</p>
        <p>
          <button className="btn primary" onClick={() => location.assign('/')}>
            Go to the overview
          </button>
        </p>
      </main>
    );
  }
}
