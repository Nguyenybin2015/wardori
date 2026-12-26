import assert from 'node:assert/strict';
import test from 'node:test';

import { aiExportPath, AI_EXPORT_PRIVACY } from '../src/ai-export.ts';

test('MR7 aiExportPath uses scope only and ignores all list filters', () => {
  assert.equal(aiExportPath('', ''), '/findings/ai-markdown');
  assert.equal(aiExportPath('101', 'production'), '/findings/ai-markdown?project=101&environment=production');
  assert.equal(aiExportPath('101', ''), '/findings/ai-markdown?project=101');
  assert.equal(aiExportPath('', 'staging'), '/findings/ai-markdown?environment=staging');
});

test('MR7 AI privacy explains that metadata leaves Wardori only through the clipboard', () => {
  assert.match(AI_EXPORT_PRIVACY, /clipboard/i);
  assert.match(AI_EXPORT_PRIVACY, /no source snippets/i);
  assert.match(AI_EXPORT_PRIVACY, /external AI/i);
});
