"use client";

import { useState } from "react";
import { Catalog, OptionNode, Values, isRelevant, pickVariant, resolve } from "./catalog";

interface ObjectFieldsProps {
  schema: Record<string, OptionNode>;
  values: Values;
  onChange: (values: Values) => void;
  catalog: Catalog;
  /** The dotted path of this object, for input ids. */
  path?: string;
}

/**
 * The fields of an object option. The required options come first; the others
 * are under "Optional settings". An option that does not apply (its
 * `relevant_when` is false) is not shown.
 */
export function ObjectFields({ schema, values, onChange, catalog, path = "" }: ObjectFieldsProps) {
  const entries = Object.entries(schema)
    .map(([name, raw]) => [name, resolve(raw, catalog)] as const)
    .filter(([, node]) => isRelevant(node, schema, values, catalog));
  const required = entries.filter(([, node]) => node.required);
  const optional = entries.filter(([, node]) => !node.required);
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
      path={`${path}${name}`}
    />
  );

  return (
    <div className="space-y-4">
      {required.map(field)}
      {optional.length > 0 && (
        <details className="rounded-md border border-gray-200" open={required.length === 0 && optional.length <= 4}>
          <summary className="cursor-pointer select-none px-3 py-2 text-sm font-medium text-gray-700">
            Optional settings ({optional.length})
          </summary>
          <div className="space-y-4 p-3 pt-1">{optional.map(field)}</div>
        </details>
      )}
    </div>
  );
}

interface OptionFieldProps {
  name: string;
  node: OptionNode;
  value: unknown;
  onChange: (value: unknown) => void;
  catalog: Catalog;
  path: string;
}

/** One option, with an input for its type. */
export function OptionField({ name, node, value, onChange, catalog, path }: OptionFieldProps) {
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
        <UnionFields node={node} value={(value as Values) ?? {}} onChange={onChange} catalog={catalog} path={path} />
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

/** A union, for example AWS authentication: pick a variant, then fill its options. */
function UnionFields({
  node,
  value,
  onChange,
  catalog,
  path,
}: {
  node: OptionNode;
  value: Values;
  onChange: (value: unknown) => void;
  catalog: Catalog;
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
          path={`${path}.`}
        />
      )}
    </div>
  );
}

/** A list: one item per line for text and numbers, JSON for objects. */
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

/** A map with free-form keys: `key=value` per line for text, JSON otherwise. */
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

/** Raw JSON, for shapes that have no simpler input. */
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

/** A placeholder from the option's example or default. */
function hint(node: OptionNode): string | undefined {
  const sample = node.example ?? node.default;
  if (sample === undefined || sample === null || typeof sample === "object") return undefined;
  return String(sample);
}
