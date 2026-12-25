import { createRoot } from 'react-dom/client';
import { App } from './App';
import { ErrorBoundary } from './ErrorBoundary';
import { Router } from './router';
import './styles.css';

const root = document.getElementById('root');
if (root)
  createRoot(root).render(
    <ErrorBoundary>
      <Router>
        <App />
      </Router>
    </ErrorBoundary>,
  );
