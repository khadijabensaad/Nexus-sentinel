import { ArrowDown, ArrowUp } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { cn } from "@/utils/format";

export interface Column<T> {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
  sortValue?: (row: T) => string | number | null;
  className?: string;
}

export function DataTable<T>({ rows, columns, rowKey, onRowClick, selectedKey, initialSort, empty, dense }: {
  rows: T[]; columns: Column<T>[]; rowKey: (r: T) => string | number; onRowClick?: (r: T) => void;
  selectedKey?: string | number | null; initialSort?: { key: string; dir: "asc" | "desc" }; empty?: ReactNode; dense?: boolean;
}) {
  const [sort, setSort] = useState(initialSort ?? null);
  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find((c) => c.key === sort.key);
    if (!col?.sortValue) return rows;
    const sv = col.sortValue;
    return [...rows].sort((a, b) => {
      const x = sv(a) ?? "", y = sv(b) ?? "";
      const r = x < y ? -1 : x > y ? 1 : 0;
      return sort.dir === "asc" ? r : -r;
    });
  }, [rows, sort, columns]);

  if (!rows.length && empty) return <>{empty}</>;
  return (
    <div className="overflow-x-auto scroll-thin">
      <table className="w-full text-sm border-separate border-spacing-0">
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} scope="col" className={cn("sticky top-0 z-[1] bg-surface/95 backdrop-blur text-left font-normal text-xs text-muted px-4 py-2.5 border-b hairline whitespace-nowrap", c.className)}>
                {c.sortValue ? (
                  <button className="inline-flex items-center gap-1 hover:text-ink" onClick={() =>
                    setSort((s) => (s?.key === c.key ? { key: c.key, dir: s.dir === "asc" ? "desc" : "asc" } : { key: c.key, dir: "asc" }))}>
                    {c.header}
                    {sort?.key === c.key && (sort.dir === "asc" ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />)}
                  </button>
                ) : c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sorted.map((r) => {
            const k = rowKey(r);
            return (
              <tr key={k} onClick={onRowClick ? () => onRowClick(r) : undefined}
                onKeyDown={onRowClick ? (e) => { if (e.key === "Enter") onRowClick(r); } : undefined}
                tabIndex={onRowClick ? 0 : undefined}
                className={cn("transition-colors", onRowClick && "cursor-pointer hover:bg-primary/5 focus:bg-primary/5 focus:outline-none", selectedKey === k && "bg-primary/10")}>
                {columns.map((c) => (
                  <td key={c.key} className={cn("px-4 border-b hairline align-middle", dense ? "py-2" : "py-2.5", c.className)}>{c.render(r)}</td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
