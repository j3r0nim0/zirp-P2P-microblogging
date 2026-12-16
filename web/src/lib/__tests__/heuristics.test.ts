import { describe, expect, it } from 'vitest';
import { evaluateBehavioralAutomation, passesWotHopFilter } from '../heuristics';

describe('heuristics: evaluateBehavioralAutomation', () => {
  const baseTs = 1_700_000_000;

  it('flags 24/7 no-sleep cadence when >= 22 distinct hourly buckets are observed in 48h', () => {
    const posts = Array.from({ length: 22 }, (_, hour) => ({
      created_at: baseTs + hour * 3600,
      content: `Hourly automated post #${hour}`,
    }));

    const res = evaluateBehavioralAutomation(posts, new Map());
    expect(res.suspectedAutomated).toBe(true);
    expect(res.automationReason).toContain('24/7');
  });

  it('does not flag normal human cadence under 22 distinct hourly buckets', () => {
    const posts = Array.from({ length: 25 }, (_, i) => ({
      created_at: baseTs + (i % 10) * 3600 + i * 30,
      content: `Normal daytime conversation post #${i}`,
    }));

    const res = evaluateBehavioralAutomation(posts, new Map());
    expect(res.suspectedAutomated).toBe(false);
  });

  it('flags sub-human long reply latency (<= 4s with > 150 chars, >= 3 times)', () => {
    const longText = 'x'.repeat(151);
    const parents = new Map<string, number>([
      ['p1', baseTs],
      ['p2', baseTs + 100],
      ['p3', baseTs + 200],
    ]);
    const replies = [
      { created_at: baseTs + 2, content: longText, reply_to: 'p1' },
      { created_at: baseTs + 104, content: longText, reply_to: 'p2' },
      { created_at: baseTs + 201, content: longText, reply_to: 'p3' },
    ];

    const res = evaluateBehavioralAutomation(replies, parents);
    expect(res.suspectedAutomated).toBe(true);
    expect(res.automationReason).toContain('reply latency');
  });

  it('does not flag replies slower than 4s or <= 150 chars', () => {
    const parents = new Map<string, number>([
      ['p1', baseTs],
      ['p2', baseTs + 100],
      ['p3', baseTs + 200],
    ]);
    const replies = [
      { created_at: baseTs + 5, content: 'x'.repeat(160), reply_to: 'p1' },
      { created_at: baseTs + 101, content: 'x'.repeat(150), reply_to: 'p2' },
      { created_at: baseTs + 201, content: 'x'.repeat(160), reply_to: 'p3' },
    ];

    const res = evaluateBehavioralAutomation(replies, parents);
    expect(res.suspectedAutomated).toBe(false);
  });

  it('enforces strictMultiPathWot on 2-hop accounts while always allowing 0-hop and 1-hop', () => {
    expect(passesWotHopFilter(0, 1, true)).toBe(true);
    expect(passesWotHopFilter(1, 1, true)).toBe(true);
    expect(passesWotHopFilter(2, 1, false)).toBe(true);
    expect(passesWotHopFilter(2, 1, true)).toBe(false);
    expect(passesWotHopFilter(2, 2, true)).toBe(true);
    expect(passesWotHopFilter(null, 3, false)).toBe(false);
  });
});
