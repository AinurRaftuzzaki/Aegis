import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ClipboardAutoClearManager, type ClipboardStatus } from './clipboard';

describe('ClipboardAutoClearManager', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('copies text and overwrites clipboard with empty string after timeout', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    const statuses: Array<ClipboardStatus | null> = [];
    const manager = new ClipboardAutoClearManager((s) => statuses.push(s), { writeText });

    await manager.copy('s3cr3t-pw', 'Password', 5);
    expect(writeText).toHaveBeenCalledWith('s3cr3t-pw');
    expect(statuses[statuses.length - 1]).toEqual({ label: 'Password', secondsRemaining: 5 });

    await vi.advanceTimersByTimeAsync(5000);
    expect(writeText).toHaveBeenLastCalledWith('');
    expect(statuses[statuses.length - 1]).toBeNull();
    manager.dispose();
  });

  it('resets countdown when copying a new value and supports immediate clearNow', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    const statuses: Array<ClipboardStatus | null> = [];
    const manager = new ClipboardAutoClearManager((s) => statuses.push(s), { writeText });

    await manager.copy('first', 'Password', 5);
    await vi.advanceTimersByTimeAsync(3000);
    await manager.copy('second', 'Username', 5);
    await vi.advanceTimersByTimeAsync(3000);

    // Should still not have cleared 'second' (3s < 5s)
    expect(writeText).not.toHaveBeenCalledWith('');

    await manager.clearNow();
    expect(writeText).toHaveBeenLastCalledWith('');
    expect(statuses[statuses.length - 1]).toBeNull();
    manager.dispose();
  });
});
