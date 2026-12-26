import { describe, expect, it } from 'vitest';
import { workflowListProgressSummary } from '../../apps/console-web/src/features/workflows.model';
import type { Workflow } from '../../apps/console-web/src/features/portal.types';

function makeWorkflow(overrides: Partial<Workflow> = {}): Workflow {
  return {
    id: '00000000-0000-4000-8000-000000000001',
    kind: 'native-change',
    clusterId: '00000000-0000-4000-8000-000000000010',
    workspaceId: '00000000-0000-4000-8000-000000000020',
    name: 'native-change',
    revision: 1,
    planRevision: 1,
    planHash: 'abc',
    state: 'pending',
    executionMode: 'approval',
    approvalRequired: true,
    createdAt: '2026-10-26T00:00:00.000Z',
    expiresAt: '2026-10-27T00:00:00.000Z',
    capabilities: { approve: false, reject: false, cancel: false, execute: false },
    ...overrides,
  };
}

describe('workflowListProgressSummary', () => {
  it('shows active V2 stage progress', () => {
    const wf = makeWorkflow({
      approval: {
        format: 2,
        policyHash: 'h',
        candidateVersion: 1,
        distinctAcrossStages: true,
        approvalSetId: null,
        stages: [
          { level: 1, name: '安全复核', mode: 'quorum', threshold: 2, state: 'active', revision: 1, candidateCount: 3, votes: 1 },
          { level: 2, name: '最终审批', mode: 'any', threshold: 1, state: 'pending', revision: 1, candidateCount: 2, votes: 0 },
        ],
      },
    });
    expect(workflowListProgressSummary(wf)).toEqual({ kind: 'stage-active', text: '安全复核 · 1/2' });
  });

  it('preserves selfApproved flag on completed V2 multi-stage workflows', () => {
    const wf = makeWorkflow({
      state: 'succeeded',
      selfApproved: true,
      approval: {
        format: 2,
        policyHash: 'h',
        candidateVersion: 1,
        distinctAcrossStages: true,
        approvalSetId: '00000000-0000-4000-8000-000000000099',
        stages: [
          { level: 1, name: '安全复核', mode: 'any', threshold: 1, state: 'approved', revision: 2, candidateCount: 1, votes: 1 },
          { level: 2, name: '最终审批', mode: 'any', threshold: 1, state: 'approved', revision: 2, candidateCount: 1, votes: 1 },
        ],
      },
    });
    expect(workflowListProgressSummary(wf)).toEqual({ kind: 'stage-completed', text: '2/2 阶段通过', selfApproved: true });
  });

  it('reports non-self-approved completed V2 workflows with selfApproved=false', () => {
    const wf = makeWorkflow({
      state: 'approved',
      approval: {
        format: 2,
        policyHash: 'h',
        candidateVersion: 1,
        distinctAcrossStages: true,
        approvalSetId: null,
        stages: [
          { level: 1, name: '审批', mode: 'any', threshold: 1, state: 'approved', revision: 2, candidateCount: 2, votes: 1 },
        ],
      },
    });
    expect(workflowListProgressSummary(wf)).toEqual({ kind: 'stage-completed', text: '1/1 阶段通过', selfApproved: false });
  });

  it('handles V1 approval tally states (self-approved, normal approved, rejected, pending, unapproved, empty)', () => {
    expect(workflowListProgressSummary(makeWorkflow({ approvalRequired: false }))).toEqual({ kind: 'not-required' });
    expect(workflowListProgressSummary(makeWorkflow({ approvalTally: undefined }))).toEqual({ kind: 'empty' });
    expect(workflowListProgressSummary(makeWorkflow({ state: 'rejected', approvalTally: { approvals: 0, rejections: 1, required: 1 } }))).toEqual({ kind: 'rejected' });
    expect(workflowListProgressSummary(makeWorkflow({ state: 'approved', selfApproved: true, approvalTally: { approvals: 1, rejections: 0, required: 1 } }))).toEqual({ kind: 'approved', text: '已批准 1/1', selfApproved: true });
    expect(workflowListProgressSummary(makeWorkflow({ state: 'approved', approvalTally: { approvals: 1, rejections: 0, required: 1 } }))).toEqual({ kind: 'approved', text: '已批准 1/1', selfApproved: false });
    expect(workflowListProgressSummary(makeWorkflow({ state: 'pending', approvalTally: { approvals: 0, rejections: 0, required: 1 } }))).toEqual({ kind: 'pending', text: '待审批 0/1' });
    expect(workflowListProgressSummary(makeWorkflow({ state: 'cancelled', approvalTally: { approvals: 0, rejections: 0, required: 1 } }))).toEqual({ kind: 'unapproved', text: '未审批 0/1' });
  });
});
