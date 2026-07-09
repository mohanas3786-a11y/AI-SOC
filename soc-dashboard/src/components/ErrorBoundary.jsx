import { Component } from "react";

export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="card flex flex-col items-center gap-2 border-l-2 border-l-red-500/50 p-4">
          <span className="text-sm font-semibold text-red-400">
            {this.props.fallback ?? "Component Error"}
          </span>
          <span className="text-xs text-zinc-500">
            {this.state.error?.message}
          </span>
        </div>
      );
    }
    return this.props.children;
  }
}
