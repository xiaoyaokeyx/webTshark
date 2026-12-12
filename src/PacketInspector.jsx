import React, { useEffect, useMemo, useRef, useState } from "react";
import ResizableSplit, { useNarrowPanes } from "./ResizableSplit.jsx";
import {
  ChevronDown,
  ChevronRight,
  Copy,
  Search,
  Star,
  GitBranch,
  ArrowUpRight,
  Check,
  Columns3,
  Filter,
  Settings2,
} from "lucide-react";
import { IconButton } from "./ui.jsx";
export function packetCondition(p, key) {
  const family = p.ipVersion === 6 ? "ipv6" : p.ipVersion === 4 ? "ip" : "eth";
  switch (key) {
    case "source":
      return `${family}.src == ${p.source}`;
    case "destination":
      return `${family}.dst == ${p.destination}`;
    case "protocol":
      return p.rtp
        ? "rtp"
        : p.transport && ["TCP", "UDP"].includes(p.protocol)
          ? p.protocol.toLowerCase()
          : { TLSv13: "tls", TLSv12: "tls" }[p.protocol.replaceAll(".", "")] ||
            p.protocol.toLowerCase();
    case "time":
      return `frame.time_relative == ${p.time}`;
    case "length":
      return `frame.len == ${p.length}`;
    default:
      return `frame.number == ${p.no}`;
  }
}
export function ContextMenu({
  context,
  onClose,
  onFilter,
  onStream,
  onRtp,
  onDecodeAs,
  onColumn,
  onColumns,
  onFitColumn,
  onAlignColumn,
  onHideColumn,
  onRemoveColumn,
  onCopy,
  onMark,
  onTimeReference,
}) {
  const ref = useRef(null);
  const [openSubmenu, setOpenSubmenuState] = useState(null);
  const openSubmenuRef = useRef(null);
  const setOpenSubmenu = (next) => {
    openSubmenuRef.current = next;
    setOpenSubmenuState(next);
  };
  useEffect(() => {
    const el = ref.current;
    el?.querySelector("button")?.focus();
    const close = (e) => {
      if (!el?.contains(e.target)) onClose();
    };
    const key = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        const active = openSubmenuRef.current;
        if (active) {
          setOpenSubmenu(null);
          requestAnimationFrame(() =>
            el?.querySelector(`[data-submenu-trigger="${active}"]`)?.focus(),
          );
        } else onClose();
        return;
      }
      if (e.key === "ArrowRight") {
        const trigger = e.target.closest?.("[data-submenu-trigger]");
        if (trigger) {
          e.preventDefault();
          const id = trigger.dataset.submenuTrigger;
          setOpenSubmenu(id);
          requestAnimationFrame(() =>
            el?.querySelector(`[data-submenu="${id}"] button:not(:disabled)`)?.focus(),
          );
          return;
        }
      }
      if (e.key === "ArrowLeft") {
        const submenu = e.target.closest?.("[data-submenu]");
        if (submenu) {
          e.preventDefault();
          const id = submenu.dataset.submenu;
          setOpenSubmenu(null);
          requestAnimationFrame(() =>
            el?.querySelector(`[data-submenu-trigger="${id}"]`)?.focus(),
          );
          return;
        }
      }
      if (["ArrowDown", "ArrowUp"].includes(e.key)) {
        e.preventDefault();
        const options = [...el.querySelectorAll("button:not(:disabled)")],
          i = options.indexOf(document.activeElement);
        options[
          (i + (e.key === "ArrowDown" ? 1 : -1) + options.length) %
            options.length
        ]?.focus();
      }
    };
    document.addEventListener("pointerdown", close);
    document.addEventListener("keydown", key);
    window.addEventListener("resize", onClose);
    return () => {
      document.removeEventListener("pointerdown", close);
      document.removeEventListener("keydown", key);
      window.removeEventListener("resize", onClose);
    };
  }, []);
  const action = (mode, prepare = false) => {
    onFilter(context.condition, mode, prepare);
    onClose();
  };
  const applyFilterOptions = [
    ["replace", "应用为过滤器"],
    ["exclude", "排除此条件"],
    ["and", "与当前条件组合（AND）"],
    ["or", "与当前条件组合（OR）"],
    ["and-not", "与当前条件组合并排除"],
  ];
  const prepareFilterOptions = [
    ["replace", "仅填入过滤栏，暂不应用"],
    ["exclude", "准备为过滤器：非选中"],
    ["and", "准备为过滤器：且选中"],
    ["or", "准备为过滤器：或选中"],
    ["and-not", "准备为过滤器：且非选中"],
  ];
  const renderFilterSubmenu = (id, title, options, prepare = false) => (
    <div
      key={id}
      className={`context-submenu-wrap ${context.x > window.innerWidth - 560 ? "opens-left" : "opens-right"}`}
      onMouseEnter={() => setOpenSubmenu(id)}
      onMouseLeave={() => {
        if (openSubmenuRef.current === id) setOpenSubmenu(null);
      }}
    >
      <button
        type="button"
        role="menuitem"
        className="context-submenu-trigger"
        aria-haspopup="menu"
        aria-expanded={openSubmenu === id}
        data-submenu-trigger={id}
        onClick={() => setOpenSubmenu(id)}
      >
        <Filter size={14} />
        <span>{title}</span>
        <ChevronRight size={14} aria-hidden="true" />
      </button>
      {openSubmenu === id && (
        <div
          role="menu"
          aria-label={title}
          className="context-submenu"
          data-submenu={id}
        >
          {options.map(([mode, label]) => (
            <button
              key={mode}
              type="button"
              role="menuitem"
              className="context-submenu-item"
              disabled={!context.condition}
              onClick={() => action(mode, prepare)}
            >
              {label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
  const renderHeaderSubmenu = (id, title, options) => (
    <div
      className={`context-submenu-wrap ${context.x > window.innerWidth - 560 ? "opens-left" : "opens-right"}`}
      onMouseEnter={() => setOpenSubmenu(id)}
      onMouseLeave={() => {
        if (openSubmenuRef.current === id) setOpenSubmenu(null);
      }}
    >
      <button
        type="button"
        role="menuitem"
        className="context-submenu-trigger"
        aria-haspopup="menu"
        aria-expanded={openSubmenu === id}
        data-submenu-trigger={id}
        onClick={() => setOpenSubmenu(id)}
      >
        <span>{title}</span>
        <ChevronRight size={14} aria-hidden="true" />
      </button>
      {openSubmenu === id && (
        <div role="menu" aria-label={title} className="context-submenu" data-submenu={id}>
          {options.map((option) => (
            <button
              key={option.id}
              type="button"
              role={id === "alignment" ? "menuitemradio" : "menuitemcheckbox"}
              aria-checked={option.checked}
              className="context-submenu-item context-submenu-choice"
              disabled={option.disabled}
              onClick={() => { option.onSelect(); onClose(); }}
            >
              <span className="context-menu-checkmark" aria-hidden="true">
                {option.checked && <Check size={14} />}
              </span>
              <span>{option.label}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
  const left = Math.max(8, Math.min(context.x, window.innerWidth - 300));
  if (context.kind === "header")
    return (
      <div
        ref={ref}
        role="menu"
        aria-label="数据包表头右键菜单"
        className="context-menu header-context-menu"
        style={{
          left,
          top: Math.max(8, Math.min(context.y, window.innerHeight - 410)),
        }}
      >
        <div className="context-caption">{context.columnLabel}</div>
        {renderHeaderSubmenu("alignment", "列内容对齐", [
          ["left", "左对齐"],
          ["center", "居中对齐"],
          ["right", "右对齐"],
        ].map(([id, label]) => ({
          id,
          label,
          checked: (context.columnAlign || "left") === id,
          onSelect: () => onAlignColumn(context.columnId, id),
        })))}
        <button role="menuitem" onClick={() => { onFitColumn(context.columnId); onClose(); }}>
          按当前页内容调整列宽
        </button>
        {renderHeaderSubmenu("visibility", "显示/隐藏列", context.columns.map((column) => ({
          id: column.id,
          label: column.label,
          checked: !column.hidden,
          disabled: !column.hidden && context.columns.filter((item) => !item.hidden).length === 1,
          onSelect: () => onHideColumn(column.id),
        })))}
        <div className="context-divider" />
        <button role="menuitem" onClick={() => { onColumns(); onClose(); }}>
          <Columns3 size={14} />
          数据包列与时间
        </button>
        <button
          role="menuitem"
          disabled={!context.canRemove}
          onClick={() => { onRemoveColumn(context.columnId); onClose(); }}
        >
          删除此列
        </button>
      </div>
    );
  return (
    <div
      ref={ref}
      role="menu"
      aria-label="数据包右键菜单"
      className="context-menu"
      style={{
        left,
        top: Math.max(8, Math.min(context.y, window.innerHeight - 440)),
      }}
    >
      <div className="context-caption">
        {context.label || "选择的字段"}
        <code>{context.condition || "该字段不能生成过滤表达式"}</code>
      </div>
      {renderFilterSubmenu("apply", "应用为过滤器", applyFilterOptions)}
      {renderFilterSubmenu(
        "prepare",
        "准备为过滤器",
        prepareFilterOptions,
        true,
      )}
      {context.origin === "field" && (
        <button
          role="menuitem"
          disabled={!context.columnField}
          onClick={() => {
            onColumn(context.columnField, context.columnLabel || context.label);
            onClose();
          }}
        >
          <Columns3 size={14} />
          应用为列
        </button>
      )}
      <div className="context-divider" />
      <button
        role="menuitem"
        onClick={() => {
          onTimeReference?.(context.packet);
          onClose();
        }}
      >
        设为时间参考点（0 秒）
      </button>
      {context.packet?.transport && (
        <button
          role="menuitem"
          onClick={() => {
            onStream(context.packet);
            onClose();
          }}
        >
          <GitBranch size={14} />
          追踪 {context.packet.transport} 流
        </button>
      )}
      {context.packet?.transport === "UDP" && (
        <button
          role="menuitem"
          onClick={() => {
            onRtp(context.packet);
            onClose();
          }}
        >
          <Settings2 size={14} />
          {context.packet.rtp
            ? "设置此 RTP 流的 PT 编解码"
            : "将此 UDP 端口解码为 RTP"}
        </button>
      )}
      {context.packet?.transport && (
        <button
          role="menuitem"
          onClick={() => {
            onDecodeAs(context.packet);
            onClose();
          }}
        >
          <Settings2 size={14} />
          解码为…
        </button>
      )}
      <button
        role="menuitem"
        onClick={() => {
          onMark(context.packet);
          onClose();
        }}
      >
        <Star size={14} />
        标记 / 取消标记数据包
      </button>
      <button
        role="menuitem"
        onClick={() => {
          onCopy(context.condition || context.label);
          onClose();
        }}
      >
        <Copy size={14} />
        复制过滤表达式
      </button>
    </div>
  );
}
function collectMatchedNodes(layers, needle) {
  const matched = new Set();
  const visit = (field) => {
    let hit = `${field.name} ${field.label} ${field.value}`
      .toLowerCase()
      .includes(needle);
    if (field.fields?.length) {
      for (const child of field.fields) {
        if (visit(child)) hit = true;
      }
    }
    if (hit) matched.add(field);
    return hit;
  };
  for (const layer of layers || []) visit(layer);
  return matched;
}
function formatHexSlice(bytes, rowStart, from, to) {
  let out = "";
  for (let j = from; j < to; j++) {
    out += bytes[rowStart + j].toString(16).padStart(2, "0");
    out += j === 7 ? "  " : " ";
  }
  return out;
}
function FieldNode({
  field,
  depth = 0,
  active,
  onSelect,
  onContext,
  matchedNodes = null,
}) {
  const [open, setOpen] = useState(
    depth === 0 && ["rtp", "webshark_rtp", "http"].includes(field.name),
  );
  const hasChildren = field.fields?.length > 0;
  if (matchedNodes && !matchedNodes.has(field)) return null;
  const expanded = matchedNodes ? true : open;
  return (
    <div className="tree-layer">
      <button
        className={`tree-row ${active === field ? "field-selected" : ""}`}
        style={{ paddingLeft: depth * 12 + 4 }}
        aria-expanded={hasChildren ? expanded : undefined}
        title={field.label}
        onClick={() => {
          if (hasChildren) setOpen(!open);
          onSelect(field);
        }}
        onContextMenu={(e) => {
          e.preventDefault();
          onSelect(field);
          onContext(e, field);
        }}
      >
        {hasChildren ? (
          expanded ? (
            <ChevronDown size={12} />
          ) : (
            <ChevronRight size={12} />
          )
        ) : (
          <span className="field-leaf" />
        )}
        <span>{field.label || `${field.name}: ${field.value}`}</span>
      </button>
      {expanded &&
        hasChildren &&
        field.fields.map((child, i) => (
          <FieldNode
            key={`${child.name}-${i}`}
            field={child}
            depth={depth + 1}
            active={active}
            onSelect={onSelect}
            onContext={onContext}
            matchedNodes={matchedNodes}
          />
        ))}
    </div>
  );
}
export default function PacketInspector({
  packet,
  detail,
  loading,
  error,
  captureId,
  onContext,
  onStream,
  onCopy,
  onMark,
  marked,
}) {
  const [tab, setTab] = useState("fields"),
    [search, setSearch] = useState(""),
    [searchOpen, setSearchOpen] = useState(false),
    [mode, setMode] = useState("hex"),
    [active, setActive] = useState(null),
    [hasNote, setHasNote] = useState(false);
  const narrow = useNarrowPanes();
  useEffect(() => {
    setActive(null);
    if (!captureId || !packet?.no) {
      setHasNote(false);
      return;
    }
    try {
      setHasNote(
        Boolean(localStorage.getItem(`webshark-note-${captureId}-${packet.no}`)),
      );
    } catch {
      setHasNote(false);
    }
  }, [captureId, packet?.no, detail]);
  const bytes = detail?.bytes || [];
  const matchedNodes = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return needle ? collectMatchedNodes(detail?.layers, needle) : null;
  }, [detail?.layers, search]);
  const asciiText = useMemo(
    () =>
      bytes
        .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : "·"))
        .join(""),
    [bytes],
  );
  const hexRows = useMemo(() => {
    const rows = [];
    for (let start = 0; start < bytes.length; start += 16) {
      const len = Math.min(16, bytes.length - start);
      let ascii = "";
      for (let j = 0; j < len; j++) {
        const b = bytes[start + j];
        ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : "·";
      }
      rows.push({
        start,
        len,
        offset: start.toString(16).padStart(4, "0"),
        fullHex: formatHexSlice(bytes, start, 0, len),
        ascii,
      });
    }
    return rows;
  }, [bytes]);
  const hlStart = active?.pos != null ? active.pos : -1;
  const hlEnd = hlStart >= 0 ? hlStart + (active?.size || 0) : -1;
  return (
    <ResizableSplit
      key={narrow ? "stacked" : "columns"}
      className="details-grid resizable-details"
      direction={narrow ? "vertical" : "horizontal"}
      storageKey={`webshark-pane-details-${narrow ? "stacked" : "columns"}`}
      defaultRatio={0.48}
      minFirst={narrow ? 230 : 240}
      minSecond={narrow ? 200 : 260}
      label={
        narrow ? "调整协议详情与字节区域高度" : "调整协议详情与字节区域宽度"
      }
    >
      <div className="protocol-panel">
        <div className="panel-toolbar detail-toolbar">
          <div className="detail-tabs">
            <button
              className={tab === "fields" ? "active" : ""}
              onClick={() => setTab("fields")}
            >
              协议详情
            </button>
            <button
              className={tab === "notes" ? "active" : ""}
              onClick={() => setTab("notes")}
            >
              数据包备注
              {hasNote && <span className="note-dot" aria-label="已有备注" />}
            </button>
          </div>
          <div className="panel-tools">
            <span className="selected-packet-label">
              {packet ? `Packet #${packet.no}` : "未选择"}
            </span>
            <IconButton
              icon={Search}
              label="搜索包内字段"
              active={searchOpen}
              onClick={() => {
                setSearchOpen(!searchOpen);
                if (searchOpen) setSearch("");
              }}
            />
            <IconButton
              icon={Star}
              label="标记当前数据包"
              disabled={!packet}
              active={marked}
              onClick={() => onMark(packet)}
            />
            <IconButton
              icon={Copy}
              label="复制数据包详情"
              disabled={!detail}
              onClick={() => onCopy(JSON.stringify(detail, null, 2))}
            />
          </div>
        </div>
        {searchOpen && (
          <div className="batch-toolbar">
            <label>
              包内字段搜索{" "}
              <input
                aria-label="包内字段搜索"
                autoFocus
                style={{ width: 180 }}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            <button onClick={() => setSearch("")}>清除</button>
          </div>
        )}
        {tab === "notes" && packet ? (
          <PacketNote
            key={`${captureId}-${packet.no}`}
            captureId={captureId}
            no={packet.no}
            onSaved={(saved) => setHasNote(Boolean(saved))}
          />
        ) : loading ? (
          <div className="details-empty">正在解码协议字段…</div>
        ) : error ? (
          <div className="details-empty error-text">{error}</div>
        ) : (
          <div className="protocol-tree">
            {detail?.layers.map((f, i) => (
              <FieldNode
                key={`${packet.no}-${f.name}-${i}`}
                field={f}
                active={active}
                matchedNodes={matchedNodes}
                onSelect={setActive}
                onContext={(e, field) =>
                  onContext({
                    origin: "field",
                    x: e.clientX,
                    y: e.clientY,
                    condition: field.filter,
                    label: field.name,
                    columnField: field.name,
                    columnLabel: field.name,
                    packet,
                  })
                }
              />
            ))}
            {!packet && (
              <div className="details-empty">选择一个数据包查看详情</div>
            )}
          </div>
        )}
      </div>
      <div className="hex-panel">
        <div className="panel-toolbar detail-toolbar">
          <div className="panel-title">
            <h2>数据包字节</h2>
            <span className="bytes-label">{bytes.length} bytes</span>
          </div>
          <div className="panel-tools">
            <div className="segmented">
              <button
                className={mode === "hex" ? "active" : ""}
                onClick={() => setMode("hex")}
              >
                HEX
              </button>
              <button
                className={mode === "ascii" ? "active" : ""}
                onClick={() => setMode("ascii")}
              >
                ASCII
              </button>
            </div>
            <IconButton
              icon={Copy}
              label="复制原始字节"
              disabled={!bytes.length}
              onClick={() =>
                onCopy(
                  bytes.map((b) => b.toString(16).padStart(2, "0")).join(" "),
                )
              }
            />
          </div>
        </div>
        <div className="hex-content">
          {mode === "ascii" ? (
            <pre className="ascii-content">{asciiText}</pre>
          ) : (
            <>
              <div className="hex-heading">
                <span>OFFSET</span>
                <span>
                  00 01 02 03 04 05 06 07&nbsp; 08 09 0A 0B 0C 0D 0E 0F
                </span>
                <span>ASCII</span>
              </div>
              {hexRows.map((row) => {
                const rowEnd = row.start + row.len;
                const hasHighlight =
                  hlStart >= 0 && hlStart < rowEnd && hlEnd > row.start;
                if (!hasHighlight) {
                  return (
                    <div className="hex-row" key={row.start}>
                      <span className="hex-offset">{row.offset}</span>
                      <span className="hex-bytes">{row.fullHex}</span>
                      <span className="hex-ascii">{row.ascii}</span>
                    </div>
                  );
                }
                const from = Math.max(0, hlStart - row.start);
                const to = Math.min(row.len, hlEnd - row.start);
                return (
                  <div className="hex-row" key={row.start}>
                    <span className="hex-offset">{row.offset}</span>
                    <span className="hex-bytes">
                      {from > 0 && formatHexSlice(bytes, row.start, 0, from)}
                      <span className="byte-highlight">
                        {formatHexSlice(bytes, row.start, from, to)}
                      </span>
                      {to < row.len &&
                        formatHexSlice(bytes, row.start, to, row.len)}
                    </span>
                    <span className="hex-ascii">
                      {from > 0 && row.ascii.slice(0, from)}
                      <span className="byte-highlight">
                        {row.ascii.slice(from, to)}
                      </span>
                      {to < row.len && row.ascii.slice(to)}
                    </span>
                  </div>
                );
              })}
            </>
          )}
        </div>
        <div className="hex-footer">
          <span>
            {active
              ? `${active.name}${active.pos != null ? ` · 字节 ${active.pos}–${active.pos + active.size - 1}` : " · 生成字段或重组数据"}`
              : "右键协议字段，可直接设置过滤器"}
          </span>
          <button
            className="text-button"
            disabled={!packet?.transport}
            onClick={() => onStream(packet)}
          >
            <GitBranch size={13} />
            追踪流
            <ArrowUpRight size={12} />
          </button>
        </div>
      </div>
    </ResizableSplit>
  );
}
function PacketNote({ captureId, no, onSaved }) {
  const key = `webshark-note-${captureId}-${no}`;
  const [note, setNote] = useState(() => {
      try {
        return localStorage.getItem(key) || "";
      } catch {
        return "";
      }
    }),
    [status, setStatus] = useState("");
  return (
    <div className="packet-note">
      <label htmlFor="packet-note">数据包 #{no} · 备注保存在当前浏览器</label>
      <textarea
        id="packet-note"
        value={note}
        onChange={(e) => {
          setNote(e.target.value);
          setStatus("");
        }}
        placeholder="记录发现…"
      />
      <div className="note-footer">
        <span role="status">{status}</span>
        <button
          className="button secondary"
          onClick={() => {
            try {
              if (note) localStorage.setItem(key, note);
              else localStorage.removeItem(key);
              onSaved?.(note);
              setStatus("已保存");
            } catch {
              setStatus("浏览器存储不可用");
            }
          }}
        >
          保存备注
        </button>
      </div>
    </div>
  );
}
