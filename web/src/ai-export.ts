export const AI_EXPORT_PRIVACY =
  'This copies issue metadata to the clipboard with no source snippets. Pasting it into an external AI sends that metadata to that provider.';

export function aiExportPath(projectId: string, environment: string): string {
  const query = new URLSearchParams();
  if (projectId) query.set('project', projectId);
  if (environment) query.set('environment', environment);
  const suffix = query.toString();
  return `/findings/ai-markdown${suffix ? `?${suffix}` : ''}`;
}

/** What to say when the export has only a part of the issues; the server writes this sentence before any text of an issue. */
export function aiExportPart(markdown: string): string {
  const m = /^These are the (\d+) most urgent of (\d+) open issues\./m.exec(markdown.split('\n### ', 1)[0] ?? '');
  return m ? `Copied the ${m[1]} most urgent of ${m[2]} open issues. All of them would be too much for an AI at once: fix these, scan again, then copy the next ones.` : '';
}
