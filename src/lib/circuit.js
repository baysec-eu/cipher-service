// Circuit-based data processing system inspired by GNU Radio
// Allows visual graph connections between operations for complex workflows
//
// This module exposes TWO things:
//  1. A set of PURE, framework-free functions (buildTopologicalOrder,
//     collectNodeInputs, resolveParams, executeGraph, serializeGraph,
//     deserializeGraph, getPortValue, resultToString). These are the real
//     graph engine used by the live UI component (CircuitCanvas.jsx) and are
//     directly unit-testable in Node. CircuitCanvas delegates all ordering,
//     parameter routing, execution and serialisation to them so there is a
//     single source of truth.
//  2. A legacy object-oriented wrapper (DataCircuit) retained for the public
//     library API and the DualViewManager. It is built on the SAME
//     topological-ordering helper and its node contract is now consistent
//     (every node's `operation` is a function taking (input, params); the
//     DualViewManager wraps registered operations through applyOperation so
//     positional dispatch stays correct). It is no longer a contradictory
//     second engine.

import { isBytesValue, valueToLegacyString } from './pipeline/pipeline.js';

// ---------------------------------------------------------------------------
// Pure graph engine
// ---------------------------------------------------------------------------

// A connection feeds the node's MAIN data input when it has no toPort or the
// toPort is the conventional 'input' port. Anything else targets a named
// parameter port.
export function isDataInput(conn) {
  return !conn.toPort || conn.toPort === 'input';
}

// Select the value carried by a specific OUTPUT port of a node result.
// Multi-output operations return an object keyed by port name; a plain result
// (string/number/single-output object) is returned unchanged for the default
// 'output' port.
export function getPortValue(result, fromPort) {
  if (
    fromPort &&
    fromPort !== 'output' &&
    result &&
    typeof result === 'object' &&
    !Array.isArray(result) &&
    !(result instanceof Uint8Array) &&
    fromPort in result
  ) {
    return result[fromPort];
  }
  return result;
}

// Coerce any node result into a string, either for on-node display or for
// feeding a downstream string-consuming operation. Lossless where possible:
// objects produced by the bitwise ops expose `.hex` which round-trips the raw
// bytes; otherwise a readable field or JSON is used.
export function resultToString(value) {
  if (value === null || value === undefined) return '';
  // Pipeline bytes value: text when it is clean UTF-8, else a lossless data URL.
  if (isBytesValue(value)) return valueToLegacyString(value);
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (value instanceof Uint8Array) {
    return Array.from(value).map(b => b.toString(16).padStart(2, '0')).join('');
  }
  if (Array.isArray(value)) return value.join('');
  if (typeof value === 'object') {
    if (typeof value.hex === 'string') return value.hex;
    if (typeof value.text === 'string') return value.text;
    if (typeof value.result === 'string') return value.result;
    if (typeof value.output === 'string') return value.output;
    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }
  return String(value);
}

// Kahn topological sort with cycle reporting. `connections` is an array of
// { from, to, ... }. Dangling edges (to/from an unknown node) are ignored.
// Returns { order, cycle } where `cycle` is null when the graph is acyclic,
// otherwise the list of node ids that could not be ordered (they participate
// in, or depend on, a cycle).
export function buildTopologicalOrder(nodeIds, connections) {
  const inDegree = new Map();
  const adj = new Map();

  nodeIds.forEach(id => {
    inDegree.set(id, 0);
    adj.set(id, []);
  });

  for (const c of connections) {
    if (!adj.has(c.from) || !inDegree.has(c.to)) continue;
    adj.get(c.from).push(c.to);
    inDegree.set(c.to, inDegree.get(c.to) + 1);
  }

  const queue = nodeIds.filter(id => inDegree.get(id) === 0);
  const order = [];

  while (queue.length > 0) {
    const current = queue.shift();
    order.push(current);
    for (const neighbor of adj.get(current)) {
      inDegree.set(neighbor, inDegree.get(neighbor) - 1);
      if (inDegree.get(neighbor) === 0) {
        queue.push(neighbor);
      }
    }
  }

  const cycle = order.length < nodeIds.length
    ? nodeIds.filter(id => !order.includes(id))
    : null;

  return { order, cycle };
}

// Gather the data input and parameter-port overrides for a node from its
// inbound connections. Values are read from `nodeResults` (keyed by source
// node id) and resolved to the correct output port. The main data input keeps
// pipeline values (text or bytes values) as they are, so binary data flows
// exactly; parameter ports are coerced to strings.
export function collectNodeInputs(node, inbound, nodeResults) {
  let inputData;
  let hasDataInput = false;
  const paramOverrides = {};

  for (const conn of inbound) {
    const rawSource = nodeResults.has(conn.from) ? nodeResults.get(conn.from) : undefined;
    const portValue = getPortValue(rawSource, conn.fromPort);
    const value = resultToString(portValue);

    if (isDataInput(conn)) {
      inputData = isBytesValue(portValue) ? portValue : value;
      hasDataInput = true;
    } else {
      paramOverrides[conn.toPort] = value;
    }
  }

  return { inputData: inputData === undefined ? '' : inputData, hasDataInput, paramOverrides };
}

// Build the final parameter object for a node. Precedence, highest first:
//   1. a value routed into a parameter port (paramOverrides)
//   2. a $variable reference resolved through the variable manager
//   3. the manually typed parameter value
// Parameter ports that have no matching typed field are still included.
export function resolveParams(node, paramOverrides, variableManager) {
  const resolved = {};
  const params = node.parameters || {};

  for (const [name, typedValue] of Object.entries(params)) {
    if (name === 'variableManager') {
      resolved[name] = typedValue;
      continue;
    }
    if (paramOverrides[name] !== undefined) {
      resolved[name] = paramOverrides[name];
      continue;
    }
    if (typeof typedValue === 'string' && typedValue.startsWith('$') && variableManager) {
      const varName = typedValue.slice(1);
      const varValue = variableManager.getVariable(varName);
      resolved[name] = varValue !== undefined ? varValue : typedValue;
      continue;
    }
    resolved[name] = typedValue;
  }

  // Parameter-port wires whose target has no pre-declared field.
  for (const [name, value] of Object.entries(paramOverrides)) {
    if (!(name in resolved)) resolved[name] = value;
  }

  return resolved;
}

// Execute an entire graph. Pure apart from the injected `applyOperation`
// dispatcher. Never throws for a node-level failure and never hangs on a
// cycle; instead it records per-node problems in the returned `errors` map.
//
// Options:
//   nodes        - array of node objects ({ id, type, operation, parameters, value })
//   connections  - array of edges ({ from, fromPort, to, toPort })
//   inputValue   - value for the primary input node
//   applyOperation - async (opId, input, paramsObject) => result
//   variableManager - optional, for $variable resolution and variable nodes
//   inputNodeId  - id of the primary input node (default 'input')
//
// Returns { results: Map, errors: Map, order, cycle }.
export async function executeGraph({
  nodes,
  connections,
  inputValue = '',
  applyOperation,
  variableManager = null,
  inputNodeId = 'input',
  signal = null,
  onNodeResult = null,
  orderEdges = [],
  // readVariable(name) -> { value } | undefined, for nodes with inputFrom.
  readVariable = null
}) {
  const results = new Map();
  const errors = new Map();
  // Nodes not run because a source failed / was skipped: id -> failing node name.
  const skipped = new Map();
  let cancelled = false;
  // Value-free forms of op errors (error.safeMessage), for secret-derived nodes.
  const errorsSafe = new Map();
  const nodeById = new Map(nodes.map(n => [n.id, n]));
  const nodeIds = nodes.map(n => n.id);
  // storeAs + passThrough: the node's output goes into the variable (and its
  // preview); its wires carry the node's INPUT on unchanged, like Linear.
  const passOn = new Map();
  const wireValues = { has: (k) => passOn.has(k) || results.has(k), get: (k) => (passOn.has(k) ? passOn.get(k) : results.get(k)) };

  // Seed source/input nodes. The designated primary input node always carries
  // the live `inputValue` (in the UI it tracks the input textarea); any other
  // input/source node carries its own stored value (a constant in the graph).
  for (const node of nodes) {
    if (node.type === 'input') {
      if (node.id === inputNodeId) {
        results.set(node.id, inputValue);
      } else {
        results.set(node.id, node.value !== undefined ? node.value : '');
      }
    }
  }
  if (!results.has(inputNodeId)) {
    results.set(inputNodeId, inputValue);
  }

  // orderEdges only affect ordering (e.g. a variable written before $name is read).
  const { order, cycle } = buildTopologicalOrder(nodeIds, orderEdges && orderEdges.length ? [...connections, ...orderEdges] : connections);

  if (cycle) {
    for (const id of cycle) {
      const node = nodeById.get(id);
      if (node && node.type !== 'input') {
        errors.set(id, 'Cycle detected: this node is part of a dependency loop and cannot run');
      }
    }
  }

  for (const id of order) {
    const node = nodeById.get(id);
    if (!node || node.type === 'input') continue;
    if (signal && signal.aborted) { cancelled = true; break; }

    const inbound = connections.filter(c => c.to === id);
    // A node whose source failed (or was skipped) is not run on an empty
    // value: it is marked skipped, like Linear stopping at the first error.
    const badSrc = inbound.find((c) => errors.has(c.from) || skipped.has(c.from));
    if (badSrc) {
      const src = nodeById.get(badSrc.from);
      skipped.set(id, skipped.get(badSrc.from) || (src && (src.name || src.id)) || badSrc.from);
      continue;
    }
    const { inputData, hasDataInput, paramOverrides } = collectNodeInputs(node, inbound, wireValues);

    if (node.type === 'operation') {
      // inputFrom: the node reads a variable instead of its data wire; with
      // passThrough the wire value (flow) still goes on unchanged.
      const fromVar = node.inputFrom ? String(node.inputFrom).replace(/^\$/, '') : '';
      if (!fromVar && inbound.length === 0) {
        errors.set(id, 'Input not connected');
        continue;
      }
      if (!fromVar && !hasDataInput) {
        errors.set(id, 'Main input not connected');
        continue;
      }
      let opInput = inputData;
      if (fromVar) {
        const v = readVariable ? readVariable(fromVar) : undefined;
        if (!v) { errors.set(id, `variable $${fromVar} is not set (step input)`); errorsSafe.set(id, `variable $${fromVar} is not set (step input)`); continue; }
        opInput = v.value;
      }
      if (!node.operation || !node.operation.id) {
        errors.set(id, 'Node has no operation');
        continue;
      }
      const resolved = resolveParams(node, paramOverrides, variableManager);
      try {
        const output = await applyOperation(node.operation.id, opInput, resolved, signal ? { signal } : undefined);
        results.set(id, output);
        if (node.storeAs && node.passThrough) passOn.set(id, inputData);
      } catch (error) {
        if ((signal && signal.aborted) || (error && error.name === 'CancelledError')) { cancelled = true; break; }
        errors.set(id, error && error.message ? error.message : String(error));
        if (error && typeof error.safeMessage === 'string') errorsSafe.set(id, error.safeMessage);
      }
    } else if (node.type === 'variable') {
      const resolved = resolveParams(node, paramOverrides, variableManager);
      if (variableManager) resolved.variableManager = variableManager;
      try {
        const output = await applyOperation(node.operation.id, inputData, resolved);
        results.set(id, output);
      } catch (error) {
        errors.set(id, error && error.message ? error.message : String(error));
        if (error && typeof error.safeMessage === 'string') errorsSafe.set(id, error.safeMessage);
      }
    } else if (node.type === 'sink' || node.type === 'output') {
      if (hasDataInput) {
        results.set(id, inputData);
      } else {
        results.set(id, '');
      }
    }
    // Lets the caller react in graph order (e.g. a variable sink storing a value
    // that later nodes read as $name).
    if (onNodeResult && results.has(id)) onNodeResult(node, results.get(id));
  }

  // Engine messages never contain values.
  for (const [id, m] of errors) {
    if (!errorsSafe.has(id) && /^(Cycle detected|Input not connected|Main input not connected|Node has no operation)/.test(m)) errorsSafe.set(id, m);
  }
  return { results, errors, errorsSafe, skipped, cancelled, order, cycle };
}

// ---------------------------------------------------------------------------
// Serialisation (round-trippable)
// ---------------------------------------------------------------------------

export function serializeGraph({ nodes = [], connections = [], variables = {}, parameterConnections = {}, metadata = {} } = {}) {
  return {
    format: 'circuit-graph',
    version: '1.1.0',
    metadata: {
      name: 'Exported Circuit',
      description: 'Circuit exported from visual editor',
      created: new Date().toISOString(),
      nodeCount: nodes.length,
      connectionCount: connections.length,
      ...metadata
    },
    nodes,
    connections,
    variables,
    parameterConnections
  };
}

export function deserializeGraph(data) {
  if (!data || data.format !== 'circuit-graph') {
    throw new Error('Invalid circuit file format');
  }
  return {
    nodes: Array.isArray(data.nodes) ? data.nodes : [],
    connections: Array.isArray(data.connections) ? data.connections : [],
    variables: data.variables || {},
    parameterConnections: data.parameterConnections || {}
  };
}

// ---------------------------------------------------------------------------
// Legacy object-oriented engine (public API / DualViewManager)
// ---------------------------------------------------------------------------

export class DataCircuit {
  constructor() {
    this.nodes = new Map();
    this.connections = new Map(); // nodeId -> [{ from, output, to, input, id }]
    this.executionOrder = [];
    this.isRunning = false;
    this.results = new Map();
  }

  // Add a processing node to the circuit
  addNode(id, config) {
    const node = {
      id: id,
      type: config.type, // 'source', 'processor', 'sink'
      operation: config.operation, // function (input, params) => result
      name: config.name || id,
      description: config.description || '',

      inputs: config.inputs || ['input'],
      outputs: config.outputs || ['output'],

      parameters: config.parameters || {},

      inputData: new Map(),
      outputData: new Map(),
      executed: false,
      error: null,

      position: config.position || { x: 0, y: 0 },
      color: config.color || this.getNodeColor(config.type)
    };

    this.nodes.set(id, node);
    this.connections.set(id, []);

    return node;
  }

  removeNode(id) {
    if (!this.nodes.has(id)) return false;

    for (const [nodeId, conns] of this.connections.entries()) {
      this.connections.set(nodeId, conns.filter(conn =>
        conn.from !== id && conn.to !== id
      ));
    }

    this.nodes.delete(id);
    this.connections.delete(id);
    this.results.delete(id);

    return true;
  }

  connect(fromId, fromPort, toId, toPort) {
    if (!this.nodes.has(fromId) || !this.nodes.has(toId)) {
      throw new Error('Node not found');
    }

    const fromNode = this.nodes.get(fromId);
    const toNode = this.nodes.get(toId);

    if (!fromNode.outputs.includes(fromPort)) {
      throw new Error(`Output port '${fromPort}' not found on node '${fromId}'`);
    }

    if (!toNode.inputs.includes(toPort)) {
      throw new Error(`Input port '${toPort}' not found on node '${toId}'`);
    }

    const existingConnections = this.connections.get(fromId);
    const duplicate = existingConnections.find(conn =>
      conn.from === fromId && conn.output === fromPort &&
      conn.to === toId && conn.input === toPort
    );

    if (duplicate) {
      throw new Error('Connection already exists');
    }

    const connection = {
      from: fromId,
      output: fromPort,
      to: toId,
      input: toPort,
      id: `${fromId}:${fromPort}->${toId}:${toPort}`
    };

    this.connections.get(fromId).push(connection);

    return connection;
  }

  disconnect(fromId, fromPort, toId, toPort) {
    if (!this.connections.has(fromId)) return false;

    const connections = this.connections.get(fromId);
    const index = connections.findIndex(conn =>
      conn.from === fromId && conn.output === fromPort &&
      conn.to === toId && conn.input === toPort
    );

    if (index >= 0) {
      connections.splice(index, 1);
      return true;
    }

    return false;
  }

  // Flat list of every connection in the circuit.
  allConnections() {
    const all = [];
    for (const conns of this.connections.values()) all.push(...conns);
    return all;
  }

  // Topological order, delegating to the shared pure helper. Throws on a
  // cycle so validate()/execute() can surface it (historical behaviour).
  calculateExecutionOrder() {
    const nodeIds = Array.from(this.nodes.keys());
    const edges = this.allConnections().map(c => ({ from: c.from, to: c.to }));
    const { order, cycle } = buildTopologicalOrder(nodeIds, edges);
    if (cycle) {
      throw new Error(`Circular dependency detected involving node(s): ${cycle.join(', ')}`);
    }
    this.executionOrder = order;
    return order;
  }

  async execute(sourceInputs = {}) {
    if (this.isRunning) {
      throw new Error('Circuit is already running');
    }

    this.isRunning = true;
    this.results.clear();

    try {
      for (const node of this.nodes.values()) {
        node.inputData.clear();
        node.outputData.clear();
        node.executed = false;
        node.error = null;
      }

      for (const [nodeId, data] of Object.entries(sourceInputs)) {
        const node = this.nodes.get(nodeId);
        if (node && node.type === 'source') {
          node.outputData.set('output', data);
          node.executed = true;
        }
      }

      this.calculateExecutionOrder();

      for (const nodeId of this.executionOrder) {
        await this.executeNode(nodeId);
      }

      const results = {};
      for (const [nodeId, node] of this.nodes.entries()) {
        if (node.type === 'sink' || node.outputs.length === 0) {
          results[nodeId] = {
            data: Object.fromEntries(node.outputData),
            node: node.name
          };
        }
      }

      this.results = new Map(Object.entries(results));
      return results;

    } catch (error) {
      throw new Error(`Circuit execution failed: ${error.message}`);
    } finally {
      this.isRunning = false;
    }
  }

  async executeNode(nodeId) {
    const node = this.nodes.get(nodeId);
    if (!node || node.executed) return;

    try {
      if (node.type === 'source') {
        node.executed = true;
        return;
      }

      this.collectInputData(nodeId);

      if (node.operation && typeof node.operation === 'function') {
        // Every node operation here follows the (input, params) contract.
        // Registered library operations are wrapped by the DualViewManager so
        // they dispatch positionally through applyOperation; template/custom
        // operations accept the params object directly.
        const inputs = Object.fromEntries(node.inputData);
        const params = node.parameters;

        let result;
        if (node.inputs.length === 1 && node.inputs[0] === 'input') {
          result = await node.operation(inputs.input, params);
        } else {
          // Multiple named inputs: pass the whole input map plus params.
          result = await node.operation(inputs, params);
        }

        if (node.outputs.length === 1 && node.outputs[0] === 'output') {
          node.outputData.set('output', result);
        } else {
          for (const output of node.outputs) {
            if (result && typeof result === 'object' && output in result) {
              node.outputData.set(output, result[output]);
            } else {
              node.outputData.set(output, result);
            }
          }
        }
      }

      node.executed = true;

    } catch (error) {
      node.error = error.message;
      throw new Error(`Node '${nodeId}' execution failed: ${error.message}`);
    }
  }

  collectInputData(nodeId) {
    const node = this.nodes.get(nodeId);
    node.inputData.clear();

    for (const connections of this.connections.values()) {
      for (const conn of connections) {
        if (conn.to === nodeId) {
          const sourceNode = this.nodes.get(conn.from);
          if (sourceNode && sourceNode.outputData.has(conn.output)) {
            node.inputData.set(conn.input, sourceNode.outputData.get(conn.output));
          }
        }
      }
    }
  }

  serialize() {
    const nodes = {};
    for (const [id, node] of this.nodes.entries()) {
      nodes[id] = {
        type: node.type,
        operation: node.operation?.name || 'custom',
        name: node.name,
        description: node.description,
        inputs: node.inputs,
        outputs: node.outputs,
        parameters: node.parameters,
        position: node.position,
        color: node.color
      };
    }

    const connections = this.allConnections();

    return {
      nodes: nodes,
      connections: connections,
      version: '1.0.0'
    };
  }

  deserialize(data, operationMap = {}) {
    this.nodes.clear();
    this.connections.clear();

    for (const [id, nodeData] of Object.entries(data.nodes)) {
      const operation = operationMap[nodeData.operation] || null;
      this.addNode(id, {
        ...nodeData,
        operation: operation
      });
    }

    for (const conn of data.connections) {
      this.connect(conn.from, conn.output, conn.to, conn.input);
    }
  }

  getVisualization() {
    const nodes = [];
    const edges = [];

    for (const [id, node] of this.nodes.entries()) {
      nodes.push({
        id: id,
        label: node.name,
        type: node.type,
        position: node.position,
        color: node.color,
        inputs: node.inputs,
        outputs: node.outputs,
        executed: node.executed,
        error: node.error
      });
    }

    for (const connections of this.connections.values()) {
      for (const conn of connections) {
        edges.push({
          id: conn.id,
          from: conn.from,
          to: conn.to,
          fromPort: conn.output,
          toPort: conn.input
        });
      }
    }

    return { nodes, edges };
  }

  getNodeColor(type) {
    const colors = {
      source: '#4CAF50',
      processor: '#2196F3',
      sink: '#FF9800',
      analysis: '#9C27B0',
      crypto: '#F44336',
      transform: '#00BCD4'
    };
    return colors[type] || '#757575';
  }

  validate() {
    const issues = [];

    for (const [nodeId, node] of this.nodes.entries()) {
      if (node.type !== 'source') {
        for (const input of node.inputs) {
          let connected = false;
          for (const connections of this.connections.values()) {
            if (connections.some(conn => conn.to === nodeId && conn.input === input)) {
              connected = true;
              break;
            }
          }
          if (!connected) {
            issues.push(`Node '${nodeId}' has unconnected input '${input}'`);
          }
        }
      }
    }

    try {
      this.calculateExecutionOrder();
    } catch (error) {
      issues.push(error.message);
    }

    return {
      valid: issues.length === 0,
      issues: issues
    };
  }
}

// Pre-built node templates for common operations
export class NodeTemplates {
  static dataSource(id, data) {
    return {
      id: id,
      type: 'source',
      name: 'Data Source',
      operation: () => data,
      inputs: [],
      outputs: ['output'],
      parameters: { data: data }
    };
  }

  static textInput(id, text = '') {
    return {
      id: id,
      type: 'source',
      name: 'Text Input',
      operation: () => text,
      inputs: [],
      outputs: ['output'],
      parameters: { text: text }
    };
  }

  static hexInput(id, hex = '') {
    return {
      id: id,
      type: 'source',
      name: 'Hex Input',
      operation: () => hex,
      inputs: [],
      outputs: ['output'],
      parameters: { hex: hex }
    };
  }

  static xorCipher(id, key = '') {
    return {
      id: id,
      type: 'processor',
      name: 'XOR Cipher',
      operation: (input, params) => {
        const keyStr = (params && params.key) || key;
        if (!keyStr) throw new Error('XOR key required');

        const inputBytes = new TextEncoder().encode(input);
        const keyBytes = new TextEncoder().encode(keyStr);
        const result = new Uint8Array(inputBytes.length);

        for (let i = 0; i < inputBytes.length; i++) {
          result[i] = inputBytes[i] ^ keyBytes[i % keyBytes.length];
        }

        return new TextDecoder().decode(result);
      },
      inputs: ['input'],
      outputs: ['output'],
      parameters: { key: key }
    };
  }

  static base64Encode(id) {
    return {
      id: id,
      type: 'processor',
      name: 'Base64 Encode',
      operation: (input) => btoa(unescape(encodeURIComponent(input))),
      inputs: ['input'],
      outputs: ['output']
    };
  }

  static base64Decode(id) {
    return {
      id: id,
      type: 'processor',
      name: 'Base64 Decode',
      operation: (input) => decodeURIComponent(escape(atob(input))),
      inputs: ['input'],
      outputs: ['output']
    };
  }

  static hexEncode(id) {
    return {
      id: id,
      type: 'processor',
      name: 'Hex Encode',
      operation: (input) => {
        return Array.from(new TextEncoder().encode(input))
          .reduce((acc, byte) => acc + byte.toString(16).padStart(2, '0'), '');
      },
      inputs: ['input'],
      outputs: ['output']
    };
  }

  static output(id, format = 'text') {
    return {
      id: id,
      type: 'sink',
      name: 'Output',
      operation: (input) => ({ [format]: input }),
      inputs: ['input'],
      outputs: [],
      parameters: { format: format }
    };
  }

  static analyze(id) {
    return {
      id: id,
      type: 'analysis',
      name: 'Data Analysis',
      operation: (input) => {
        const length = input.length;
        const chars = {};
        for (const char of input) {
          chars[char] = (chars[char] || 0) + 1;
        }

        return {
          length: length,
          uniqueChars: Object.keys(chars).length,
          frequencies: chars,
          entropy: calculateEntropy(chars, length)
        };
      },
      inputs: ['input'],
      outputs: ['analysis'],
      color: '#9C27B0'
    };
  }
}

// Helper function for entropy calculation
function calculateEntropy(freq, total) {
  let entropy = 0;
  for (const count of Object.values(freq)) {
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return entropy.toFixed(4);
}

// Export the circuit system
export { DataCircuit as default };
