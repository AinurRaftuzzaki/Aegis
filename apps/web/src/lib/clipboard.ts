export interface ClipboardStatus {
  label: string;
  secondsRemaining: number;
}

export interface ClipboardWriter {
  writeText: (text: string) => Promise<void>;
}

export class ClipboardAutoClearManager {
  private intervalId: ReturnType<typeof setInterval> | null = null;
  private secondsRemaining = 0;
  private currentLabel = '';

  constructor(
    private readonly onStatusChange: (status: ClipboardStatus | null) => void,
    private readonly writer?: ClipboardWriter,
  ) {}

  private getWriter(): ClipboardWriter | null {
    if (this.writer) return this.writer;
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      return navigator.clipboard;
    }
    return null;
  }

  private stopTimer(): void {
    if (this.intervalId !== null) {
      clearInterval(this.intervalId);
      this.intervalId = null;
    }
  }

  async copy(text: string, label: string, clearAfterSeconds = 20): Promise<void> {
    const writer = this.getWriter();
    if (!writer) {
      throw new Error('Clipboard API tidak tersedia');
    }

    this.stopTimer();
    await writer.writeText(text);

    this.currentLabel = label;
    this.secondsRemaining = clearAfterSeconds;
    this.onStatusChange({ label: this.currentLabel, secondsRemaining: this.secondsRemaining });

    this.intervalId = setInterval(() => {
      this.secondsRemaining -= 1;
      if (this.secondsRemaining <= 0) {
        void this.clearNow();
      } else {
        this.onStatusChange({ label: this.currentLabel, secondsRemaining: this.secondsRemaining });
      }
    }, 1000);
  }

  async clearNow(): Promise<void> {
    this.stopTimer();
    const writer = this.getWriter();
    if (writer) {
      try {
        await writer.writeText('');
      } catch {
        // Ignore if browser blocks background clipboard write
      }
    }
    this.secondsRemaining = 0;
    this.currentLabel = '';
    this.onStatusChange(null);
  }

  dispose(): void {
    this.stopTimer();
  }
}
