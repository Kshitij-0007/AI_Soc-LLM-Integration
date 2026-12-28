import test from 'node:test'
import assert from 'node:assert/strict'
import { findings, submit, status } from '../src/api.js'

test('upload preserves model selection per file and leaves the boundary to the browser', async (t) => {
  const files = [new File(['abc'], 'first.csv'), new File(['abc'], 'next.jsonl')]
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(url, '/api/runs')
    assert.equal(options.method, 'POST')
    assert.equal(options.headers['Content-Type'], undefined)
    assert.deepEqual(
      options.body.getAll('files[]').map((file) => file.name),
      ['first.csv', 'next.jsonl'],
    )
    assert.deepEqual(options.body.getAll('lanes[]'), ['netflow', 'siem_edr'])
    return Response.json({ run_id: 'run1' })
  })
  const result = await submit([
    { file: files[0], lane: 'netflow' },
    { file: files[1], lane: 'siem_edr' },
  ])
  assert.equal(result.run_id, 'run1')
})

test('results retain source and never count failed or repeated lanes twice', async (t) => {
  const calls = t.mock.method(globalThis, 'fetch', async (url) => {
    if (url.endsWith('/incidents'))
      return Response.json({
        incidents: [
          {
            incident_id: '1',
            severity: 'critical',
            lanes: ['netflow'],
            score: 0.9,
            tactics: ['Impact', 'Impact'],
          },
        ],
      })
    assert.equal(url, '/api/runs/id/results?lane=netflow&limit=10000')
    return Response.json({ rows: [{ predicted_class: 'BENIGN' }, { predicted_class: 'DoS' }] })
  })
  const run = {
    run_id: 'id',
    jobs: [
      { status: 'done', lane_id: 'netflow' },
      { status: 'done', lane_id: 'netflow' },
      { status: 'failed', lane_id: 'cloud_entity' },
    ],
  }
  const { incidents, rows } = await findings(run)
  assert.equal(calls.mock.callCount(), 2)
  assert.equal(incidents[0].tactic, 'Impact')
  assert.equal(incidents[0].risk, 90)
  assert.equal(rows[0].lane, 'netflow')
  assert.deepEqual(
    rows.map((r) => r.warning),
    [false, true],
  )
})

test('validation failures reach the UI', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ detail: [{ msg: 'Invalid lane' }] }, { status: 422 }),
  )
  await assert.rejects(status('id'), /Invalid lane/)
})
