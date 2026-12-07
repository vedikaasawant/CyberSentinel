import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";

interface Props {
  children: ReactNode;
  routeKey: string;
  onResetOverview: () => void;
}

interface State {
  error: Error | null;
}

export class RouteErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("CyberSentinel view render error:", error, info);
  }

  componentDidUpdate(prevProps: Props): void {
    if (prevProps.routeKey !== this.props.routeKey && this.state.error) {
      this.setState({ error: null });
    }
  }

  render() {
    if (this.state.error) {
      return (
        <div
          role="alert"
          className="bg-[var(--cs-surface)] border border-[#f2c4c4] rounded-[4px] p-5 max-w-[680px] space-y-3"
        >
          <div className="flex items-center gap-2 text-[#a61b1b] font-semibold text-[15px]">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>Unable to render {this.props.routeKey} view</span>
          </div>
          <p className="text-[13px] text-[var(--cs-text-muted)] m-0">
            A client-side rendering error occurred while formatting data for this panel:{" "}
            <code className="font-mono-tabular bg-[#fbeaea] text-[#a61b1b] px-1.5 py-0.5 rounded">
              {this.state.error.message || "Unexpected rendering failure"}
            </code>
          </p>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => this.setState({ error: null })}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px] font-medium rounded-[4px] border border-[var(--cs-border)] bg-white hover:bg-[#f6f7f9]"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Retry View
            </button>
            <button
              type="button"
              onClick={() => {
                this.setState({ error: null });
                this.props.onResetOverview();
              }}
              className="px-3 py-1.5 text-[12px] font-medium rounded-[4px] bg-[var(--cs-accent)] text-white hover:opacity-95"
            >
              Return to Overview
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
