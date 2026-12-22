import { Component, type ReactNode } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import type { Lang } from '../i18n';

interface Props {
  lang?: Lang;
  label?: string;
  /** When any of these change (e.g. a new lookup), a failed boundary resets
   *  itself instead of staying broken until a full page refresh. */
  resetKeys?: unknown[];
  children: ReactNode;
}

interface State {
  failed: boolean;
}

/** One broken card must never white-screen the whole app. */
export class ErrorBoundary extends Component<Props, State> {
  // @types/react is not installed in this repo; declare the base members used.
  declare props: Props;
  declare setState: (partial: Partial<State>) => void;
  state: State = { failed: false };

  static getDerivedStateFromError(): State {
    return { failed: true };
  }

  componentDidCatch(error: unknown) {
    console.error('CheckHost card failed:', this.props.label || '', error);
  }

  componentDidUpdate(prevProps: Props) {
    if (!this.state.failed) return;
    const prev = prevProps.resetKeys || [];
    const next = this.props.resetKeys || [];
    const changed =
      prev.length !== next.length || prev.some((v, i) => !Object.is(v, next[i]));
    if (changed) this.setState({ failed: false });
  }

  render() {
    if (!this.state.failed) return this.props.children;
    const bn = this.props.lang === 'bn';
    return (
      <section className="rounded-2xl bg-white border border-rose-200 shadow-sm p-5 sm:p-6">
        <div role="alert" className="text-xs text-rose-800 bg-rose-50 border border-rose-200 rounded-lg p-3">
          <p className="flex gap-2 items-center">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            {bn
              ? 'এই অংশটি লোড করা যায়নি। বাকি পেজ ঠিক আছে।'
              : 'This section could not be loaded. The rest of the page still works.'}
          </p>
          <button
            type="button"
            onClick={() => this.setState({ failed: false })}
            className="mt-2.5 inline-flex min-h-10 items-center gap-1.5 rounded-lg bg-rose-700 px-3.5 py-2 text-xs font-semibold text-white hover:bg-rose-800 cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {bn ? 'আবার চেষ্টা করুন' : 'Retry this section'}
          </button>
        </div>
      </section>
    );
  }
}
