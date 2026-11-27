"use client";

import { useState } from "react";
import { OptionCatalog, OptionNode, Values, View, childView, isBasic, isRelevant, isUnset, pickVariant, resolve, stillRequired } from "./catalog";

interface ObjectFieldsProps {
  schema: Record<string, OptionNode>;
  values: Values;
  onChange: (values: Values) => void;
  catalog: OptionCatalog;
  /** What to show: basic or advanced mode, and the hidden (preset) options. Shows all by default. */
  view?: View;
  /** The dotted path of this object, for input ids. */
  path?: string;
}

const SHOW_ALL: View = { advanced: true };

/** Returns the value with the hidden (preset) paths removed. */
function withoutHidden(value: unknown, hidden: string[] | undefined): unknown {
  if (!hidden || !value || typeof value !== "object" || Array.isArray(value)) return value;
  const out: Values = {};
  for (const [key, inner] of Object.entries(value as Values)) {
    if (hidden.includes(key)) continue;
    const nested = hidden.filter((p) => p.startsWith(`${key}.`)).map((p) => p.slice(key.length + 1));
    const kept = withoutHidden(inner, nested.length ? nested : undefined);
    if (!isUnset(kept)) out[key] = kept;
  }
  return out;
}

/**
 * The fields of an object option: the required options, then the basic ones,
 * then, in advanced mode, the rest. An option that does not apply (its
 * `relevant_when` is false) or that is hidden (a delivery's preset) is not
 * shown. A value set on an option that basic mode hides is kept.
 */
export function ObjectFields({ schema, values, onChange, catalog, view = SHOW_ALL, path = "" }: ObjectFieldsProps) {
  const entries = Object.entries(schema)
    .map(([name, raw]) => {
      const node = resolve(raw, catalog);
      // A required group whose required fields are all preset needs nothing from the user.
      return [name, node.required && !stillRequired(name, node, values[name], view, catalog) ? { ...node, required: false } : node] as const;
    })
    .filter(([name]) => !(view.hidden ?? []).includes(name))
    .filter(([, node]) => isRelevant(node, schema, values, catalog));
  const required = entries.filter(([, node]) => node.required);
  const basic = entries.filter(([name, node]) => !node.required && isBasic(name, node, view.basic));
  const advanced = entries.filter(([name, node]) => !isBasic(name, node, view.basic));
  // Advanced values the user set; a preset's values do not count.
  const hiddenSet = view.advanced
    ? 0
    : advanced.filter(([name]) => !isUnset(withoutHidden(values[name], childView(view, name).hidden))).length;
  const setOne = (name: string, value: unknown) => {
    const next = { ...values };
    if (value === undefined) delete next[name];
    else next[name] = value;
    onChange(next);
  };
  const field = ([name, node]: readonly [string, OptionNode]) => (
    <OptionField
      key={name}
      name={name}
      node={node}
      value={values[name]}
      onChange={(v) => setOne(name, v)}
      catalog={catalog}
      view={childView(view, name)}
      path={`${path}${name}`}
    />
  );

  return (
    <div className="space-y-4">
      {required.map(field)}
      {basic.map(field)}
      {view.advanced && advanced.length > 0 && (
        <>
          {required.length + basic.length > 0 && (
            <div className="flex items-center gap-2 pt-2 text-xs font-medium uppercase tracking-wide text-gray-500">
              <span>Advanced</span>
              <span className="h-px flex-1 bg-gray-200" />
            </div>
          )}
          {advanced.map(field)}
        </>
      )}
      {hiddenSet > 0 && (
        <p className="text-xs text-gray-500">
          {hiddenSet} advanced {hiddenSet === 1 ? "setting is" : "settings are"} set here and will be saved.
        </p>
      )}
    </div>
  );
}

interface OptionFieldProps {
  name: string;
  node: OptionNode;
  value: unknown;
  onChange: (value: unknown) => void;
  catalog: OptionCatalog;
  view?: View;
  path: string;
}

/** Renders one option with an input that fits its type. */
export function OptionField({ name, node, value, onChange, catalog, view = SHOW_ALL, path }: OptionFieldProps) {
  const label = (
    <label className="input-label" htmlFor={path}>
      <span className="font-mono">{name}</span>
      {node.required && " *"}
      {node.unit && <span className="text-gray-400 font-normal"> ({node.unit})</span>}
    </label>
  );
  const help = node.description && (
    <p className="text-xs text-gray-500 mt-1 line-clamp-3" title={node.description}>
      {node.description}
    </p>
  );
  const placeholder = hint(node);

  if (node.type === "object" && node.variants) {
    return (
      <fieldset className="rounded-md border border-gray-200 p-3">
        <legend className="px-1 text-sm font-medium text-gray-700 font-mono">{name}</legend>
        {help}
        <UnionFields
          node={node}
          value={(value as Values) ?? {}}
          onChange={onChange}
          catalog={catalog}
          view={view}
          path={path}
        />
      </fieldset>
    );
  }

  if (node.type === "object" && node.options) {
    return (
      <fieldset className="rounded-md border border-gray-200 p-3">
        <legend className="px-1 text-sm font-medium text-gray-700 font-mono">
          {name}
          {node.required && " *"}
        </legend>
        {help}
        <div className="mt-3">
          <ObjectFields
            schema={node.options}
            values={(value as Values) ?? {}}
            onChange={(v) => onChange(Object.keys(v).length ? v : undefined)}
            catalog={catalog}
            view={view}
            path={`${path}.`}
          />
        </div>
      </fieldset>
    );
  }

  let input;
  switch (node.type) {
    case "bool":
      input = (
        <select
          id={path}
          className="input-base"
          value={value === undefined ? "" : String(value)}
          onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value === "true")}
        >
          <option value="">{node.default === undefined ? "(not set)" : `Default (${String(node.default)})`}</option>
          <option value="true">true</option>
          <option value="false">false</option>
        </select>
      );
      break;
    case "uint":
    case "float":
      input = (
        <input
          id={path}
          type="number"
          min={node.type === "uint" ? 0 : undefined}
          step={node.type === "uint" ? 1 : "any"}
          className="input-base"
          placeholder={placeholder}
          value={value === undefined ? "" : String(value)}
          onChange={(e) => {
            if (e.target.value === "") return onChange(undefined);
            const n = node.type === "uint" ? parseInt(e.target.value, 10) : parseFloat(e.target.value);
            onChange(Number.isNaN(n) ? undefined : n);
          }}
        />
      );
      break;
    case "array":
      input = <ListInput id={path} node={node} value={value} onChange={onChange} placeholder={placeholder} />;
      break;
    case "map":
      input = <MapInput id={path} node={node} value={value} onChange={onChange} />;
      break;
    default:
      input = node.enum ? (
        <select
          id={path}
          className="input-base"
          value={(value as string) ?? ""}
          onChange={(e) => onChange(e.target.value || undefined)}
        >
          <option value="">{node.default !== undefined ? `Default (${String(node.default)})` : "Select..."}</option>
          {Object.entries(node.enum).map(([choice, description]) => (
            <option key={choice} value={choice} title={description}>
              {choice}
            </option>
          ))}
        </select>
      ) : (
        <input
          id={path}
          type={node.secret ? "password" : "text"}
          maxLength={node.type === "char" ? 1 : undefined}
          autoComplete={node.secret ? "new-password" : "off"}
          className="input-base"
          placeholder={placeholder}
          value={(value as string) ?? ""}
          onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value)}
        />
      );
  }

  return (
    <div>
      {label}
      {input}
      {help}
    </div>
  );
}

/** Renders a union, for example AWS authentication: pick a variant, then fill its options. */
function UnionFields({
  node,
  value,
  onChange,
  catalog,
  view,
  path,
}: {
  node: OptionNode;
  value: Values;
  onChange: (value: unknown) => void;
  catalog: OptionCatalog;
  view: View;
  path: string;
}) {
  const variants = node.variants ?? {};
  const [chosen, setChosen] = useState<string>(() => pickVariant(node, value) ?? Object.keys(variants)[0]);
  const variant = variants[chosen];
  return (
    <div className="space-y-3 mt-2">
      <select
        id={path}
        className="input-base"
        value={chosen}
        onChange={(e) => {
          setChosen(e.target.value);
          // Each variant has its own options, so start empty.
          onChange(undefined);
        }}
      >
        {Object.entries(variants).map(([key, v]) => (
          <option key={key} value={key}>
            {v.title}
          </option>
        ))}
      </select>
      {variant?.description && <p className="text-xs text-gray-500">{variant.description}</p>}
      {variant && (
        <ObjectFields
          schema={variant.options}
          values={value}
          onChange={(v) => onChange(Object.keys(v).length ? v : undefined)}
          catalog={catalog}
          view={view}
          path={`${path}.`}
        />
      )}
    </div>
  );
}

/** Renders a list: one item per line for text and numbers, JSON for objects. */
function ListInput({
  id,
  node,
  value,
  onChange,
  placeholder,
}: {
  id: string;
  node: OptionNode;
  value: unknown;
  onChange: (value: unknown) => void;
  placeholder?: string;
}) {
  const itemType = node.items?.type;
  if (itemType === "object") {
    return <JsonInput id={id} value={value} onChange={onChange} placeholder="[{ ... }]" />;
  }
  const text = Array.isArray(value) ? value.join("\n") : "";
  return (
    <textarea
      id={id}
      className="input-base font-mono text-sm min-h-[64px]"
      placeholder={placeholder ? `${placeholder}\n(one per line)` : "One per line"}
      value={text}
      onChange={(e) => {
        const items = e.target.value.split("\n").map((s) => s.trim()).filter(Boolean);
        const numeric = itemType === "uint" || itemType === "float";
        onChange(items.length ? (numeric ? items.map(Number) : items) : undefined);
      }}
    />
  );
}

/** Renders a map with free-form keys: `key=value` per line for text, JSON otherwise. */
function MapInput({
  id,
  node,
  value,
  onChange,
}: {
  id: string;
  node: OptionNode;
  value: unknown;
  onChange: (value: unknown) => void;
}) {
  const entries = value && typeof value === "object" ? Object.entries(value as Values) : [];
  const [text, setText] = useState(entries.map(([k, v]) => `${k}=${v}`).join("\n"));
  if (node.values && node.values.type !== "string") {
    return <JsonInput id={id} value={value} onChange={onChange} placeholder="{ ... }" />;
  }
  return (
    <textarea
      id={id}
      className="input-base font-mono text-sm min-h-[64px]"
      placeholder={"key=value\n(one per line)"}
      value={text}
      onChange={(e) => {
        setText(e.target.value);
        const map: Values = {};
        for (const line of e.target.value.split("\n")) {
          const at = line.indexOf("=");
          if (at > 0) map[line.slice(0, at).trim()] = line.slice(at + 1).trim();
        }
        onChange(Object.keys(map).length ? map : undefined);
      }}
    />
  );
}

/** Renders raw JSON, for shapes that have no simpler input. */
function JsonInput({
  id,
  value,
  onChange,
  placeholder,
}: {
  id: string;
  value: unknown;
  onChange: (value: unknown) => void;
  placeholder: string;
}) {
  const [text, setText] = useState(value === undefined ? "" : JSON.stringify(value, null, 2));
  const [invalid, setInvalid] = useState(false);
  return (
    <>
      <textarea
        id={id}
        className={`input-base font-mono text-sm min-h-[80px] ${invalid ? "border-red-400" : ""}`}
        placeholder={placeholder}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          if (!e.target.value.trim()) {
            setInvalid(false);
            return onChange(undefined);
          }
          try {
            onChange(JSON.parse(e.target.value));
            setInvalid(false);
          } catch {
            setInvalid(true);
          }
        }}
      />
      {invalid && <p className="text-xs text-red-600 mt-1">Not valid JSON yet.</p>}
    </>
  );
}

/** Returns a placeholder from the option's example or default. */
function hint(node: OptionNode): string | undefined {
  const sample = node.example ?? node.default;
  if (sample === undefined || sample === null || typeof sample === "object") return undefined;
  return String(sample);
}
