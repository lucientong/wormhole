import { Component, createMemo, createSignal, Show, For } from "solid-js";

interface JsonViewerProps {
  data: string | undefined;
  maxHeight?: string;
}

const LARGE_JSON_THRESHOLD = 50_000;

const JsonViewer: Component<JsonViewerProps> = (props) => {
  const [forceExpand, setForceExpand] = createSignal(false);

  const isLarge = createMemo(
    () => (props.data?.length ?? 0) > LARGE_JSON_THRESHOLD
  );

  const formatted = createMemo(() => {
    if (!props.data) return null;

    if (isLarge() && !forceExpand()) {
      return {
        type: "large" as const,
        data: props.data,
      };
    }

    try {
      const parsed = JSON.parse(props.data);
      return {
        type: "json" as const,
        data: parsed,
      };
    } catch {
      return {
        type: "text" as const,
        data: props.data,
      };
    }
  });

  return (
    <div
      class="font-mono text-[12px] leading-relaxed overflow-auto bg-[var(--color-bg-primary)] rounded p-3"
      style={{ "max-height": props.maxHeight || "400px" }}
    >
      <Show
        when={formatted()}
        fallback={
          <span class="text-[var(--color-text-muted)] italic">No content</span>
        }
      >
        {(f) => (
          <Show
            when={f().type === "json"}
            fallback={
              <div>
                <Show when={f().type === "large"}>
                  <div class="flex items-center justify-between gap-2 mb-2 px-2 py-1 rounded bg-[var(--color-bg-tertiary)] text-[11px] text-[var(--color-text-secondary)]">
                    <span>
                      Large payload ({(props.data?.length ?? 0).toLocaleString()} bytes) — showing raw preview
                    </span>
                    <button
                      type="button"
                      class="px-2 py-0.5 rounded bg-[var(--color-bg-elevated)] text-[var(--color-text-primary)] hover:opacity-90"
                      onClick={() => setForceExpand(true)}
                    >
                      Render JSON tree
                    </button>
                  </div>
                </Show>
                <pre class="whitespace-pre-wrap break-all text-[var(--color-text-primary)]">
                  {f().data as string}
                </pre>
              </div>
            }
          >
            <JsonNode value={f().data} depth={0} />
          </Show>
        )}
      </Show>
    </div>
  );
};

interface JsonNodeProps {
  value: unknown;
  depth: number;
}

const JsonNode: Component<JsonNodeProps> = (props) => {
  const isContainer = () =>
    props.value !== null && typeof props.value === "object";

  const [collapsed, setCollapsed] = createSignal(
    isContainer() &&
      props.depth >= 2 &&
      (Array.isArray(props.value)
        ? props.value.length > 20
        : Object.keys(props.value as Record<string, unknown>).length > 20)
  );

  const renderValue = () => {
    const val = props.value;

    if (val === null) {
      return <span class="text-[var(--color-accent-purple)]">null</span>;
    }

    if (typeof val === "boolean") {
      return (
        <span class="text-[var(--color-accent-purple)]">
          {val ? "true" : "false"}
        </span>
      );
    }

    if (typeof val === "number") {
      return <span class="text-[var(--color-accent-blue)]">{val}</span>;
    }

    if (typeof val === "string") {
      return (
        <span class="text-[var(--color-accent-green)]">
          {JSON.stringify(val)}
        </span>
      );
    }

    if (Array.isArray(val)) {
      if (val.length === 0) {
        return <span class="text-[var(--color-text-muted)]">[]</span>;
      }
      if (collapsed()) {
        return (
          <button
            type="button"
            class="text-[var(--color-text-muted)] hover:text-[var(--color-text-primary)]"
            onClick={() => setCollapsed(false)}
          >
            [{val.length} items…]
          </button>
        );
      }
      return (
        <span>
          <button
            type="button"
            class="text-[var(--color-text-muted)] hover:text-[var(--color-text-primary)]"
            onClick={() => setCollapsed(true)}
            title="Collapse array"
          >
            [
          </button>
          <div>
            <For each={val}>
              {(item, i) => (
                <div style={{ "padding-left": "16px" }}>
                  <JsonNode value={item} depth={props.depth + 1} />
                  <Show when={i() < val.length - 1}>
                    <span class="text-[var(--color-text-muted)]">,</span>
                  </Show>
                </div>
              )}
            </For>
          </div>
          <span class="text-[var(--color-text-muted)]">]</span>
        </span>
      );
    }

    if (typeof val === "object") {
      const entries = Object.entries(val as Record<string, unknown>);
      if (entries.length === 0) {
        return <span class="text-[var(--color-text-muted)]">{"{}"}</span>;
      }
      if (collapsed()) {
        return (
          <button
            type="button"
            class="text-[var(--color-text-muted)] hover:text-[var(--color-text-primary)]"
            onClick={() => setCollapsed(false)}
          >
            {"{"}
            {entries.length} keys…{"}"}
          </button>
        );
      }
      return (
        <span>
          <button
            type="button"
            class="text-[var(--color-text-muted)] hover:text-[var(--color-text-primary)]"
            onClick={() => setCollapsed(true)}
            title="Collapse object"
          >
            {"{"}
          </button>
          <div>
            <For each={entries}>
              {([key, v], i) => (
                <div style={{ "padding-left": "16px" }}>
                  <span class="text-[var(--color-accent-red)]">
                    {JSON.stringify(key)}
                  </span>
                  <span class="text-[var(--color-text-muted)]">: </span>
                  <JsonNode value={v} depth={props.depth + 1} />
                  <Show when={i() < entries.length - 1}>
                    <span class="text-[var(--color-text-muted)]">,</span>
                  </Show>
                </div>
              )}
            </For>
          </div>
          <span class="text-[var(--color-text-muted)]">{"}"}</span>
        </span>
      );
    }

    return <span class="text-[var(--color-text-primary)]">{String(val)}</span>;
  };

  return <>{renderValue()}</>;
};

export default JsonViewer;
