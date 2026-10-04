/** Stable Node/TypeScript core boundary for Agent harnesses and shared contracts. */
export const WORKSPACE_NODE_CORE = "workspace_node_core";

export interface WorkspaceManifest {
  name: string;
  version: string;
  runtime: "node" | "rust" | "python";
}
