// Visible editing templates only. They are never loaded into the request form
// on startup or route change, and are never submitted without the user's edit.
export const INPUT_EXAMPLES = Object.freeze({
  G: {
    task: '【記入】登録した環境・要件・技術資料を根拠に、検討したいAWS設計の目的を記載してください。',
    stage: 'DRAFT',
  },
  C: {
    incident: {
      symptom: '【記入】報告された症状を記載してください。原因や正常性を未確認のまま断定しないでください。',
      occurred_at: '2026-11-30T00:00:00Z',
      window: { start: '2026-11-29T23:50:00Z', end: '2026-11-30T00:10:00Z' },
      targets: ['REPLACE_TARGET_REF'],
      unknowns: ['【記入】未確認事項を記載してください。'],
      baseline_ref: null,
      evidence_selections: [],
    },
  },
});

export function inputExample(route) {
  if (!Object.hasOwn(INPUT_EXAMPLES, route)) throw new Error('INPUT_ROUTE_INVALID');
  return JSON.stringify(INPUT_EXAMPLES[route], null, 2);
}
