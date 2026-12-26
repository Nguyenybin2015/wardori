export const AI_EXPORT_PRIVACY =
  'This copies issue metadata to the clipboard with no source snippets. Pasting it into an external AI sends that metadata to that provider.';

export function aiExportPath(projectId: string, environment: string): string {
  const query = new URLSearchParams();
  if (projectId) query.set('project', projectId);
  if (environment) query.set('environment', environment);
  const suffix = query.toString();
  return `/findings/ai-markdown${suffix ? `?${suffix}` : ''}`;
}
