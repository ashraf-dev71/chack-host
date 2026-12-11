import { Component, type ReactNode } from 'react';
import { AlertTriangle } from 'lucide-react';
import type { Lang } from '../i18n';

interface Props {
  lang?: Lang;
  label?: string;
  children: ReactNode;
}

interface State {
  failed: boolean;
}

/** One broken card must never white-screen the whole app. */
export class ErrorBoundary extends Component<Props, State> {
  declare props: Props;
  state: State = { failed: false };

  static getDerivedStateFromError(): State {
    return { failed: true };
  }

  componentDidCatch(error: unknown) {
    console.error('CheckHost card failed:', this.props.label || '', error);
  }

  render() {
    if (!this.state.failed) return this.props.children;
    const bn = this.props.lang === 'bn';
    return (
      <section className="rounded-2xl bg-white border border-rose-200 shadow-sm p-5 sm:p-6">
        <p className="text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg p-3 flex gap-2 items-center">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          {bn
            ? 'এই অংশটি লোড করা যায়নি। বাকি পেজ ঠিক আছে — আবার চেষ্টা করতে পেজ রিফ্রেশ করুন।'
            : 'This section could not be loaded. The rest of the page still works — refresh to retry.'}
        </p>
      </section>
    );
  }
}
