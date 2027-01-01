"use client";

import { useEffect, useRef, type ReactNode } from "react";
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";
import { cn } from "@/lib/cn";
import { EmptyState } from "./empty-state";
import { ErrorState } from "./error-state";

export interface DataTableColumn<T> {
  key: string;
  header: ReactNode;
  cell: (row: T, index: number) => ReactNode;
  /** Label shown above the value in mobile cards. Defaults to the header when it is text. */
  mobileLabel?: string;
  /** Mobile card: show label above a full-width value (for long text/actions). */
  mobileFull?: boolean;
  /** Omit this column from mobile cards. */
  hideOnMobile?: boolean;
  /** Passed to onSortChange when the header is activated. */
  sortKey?: string;
  align?: "left" | "right" | "center";
  className?: string;
  headerClassName?: string;
  /** Hide this column in the desktop table below the given breakpoint. */
  hideBelow?: "lg" | "xl";
}

export interface SortState {
  key: string;
  direction: "asc" | "desc";
}

export interface ResponsiveDataTableProps<T> {
  columns: DataTableColumn<T>[];
  rows: T[];
  rowKey: (row: T, index: number) => string;
  /** Accessible table caption (rendered for screen readers). */
  caption: string;
  loading?: boolean;
  error?: unknown;
  onRetry?: () => void;
  /** Shown when there are no rows at all. */
  empty?: ReactNode;
  /** Shown when filters/search hide all rows. */
  filteredEmpty?: ReactNode;
  sort?: SortState | null;
  onSortChange?: (sortKey: string) => void;
  selectable?: boolean;
  selectedKeys?: string[];
  onSelectionChange?: (keys: string[]) => void;
  rowActions?: (row: T) => ReactNode;
  actionsHeader?: string;
  rowClassName?: (row: T) => string | undefined;
  density?: "comfortable" | "compact";
  footer?: ReactNode;
  /** Some columns were unavailable — show the note instead of hiding the gap. */
  partial?: boolean;
  partialNote?: string;
  skeletonRows?: number;
  className?: string;
}

const HIDE_BELOW_CLASS: Record<"lg" | "xl", string> = {
  lg: "hidden lg:table-cell",
  xl: "hidden xl:table-cell",
};

function SkeletonTable({ rows, hasActions }: { rows: number; hasActions: boolean }) {
  return (
    <div className="overflow-hidden rounded-card border border-line bg-glass-1">
      <div className="flex items-center gap-4 border-b border-line bg-[var(--bg-solid)] px-4 py-3.5">
        <div className="skeleton-block h-3.5 w-28" />
        <div className="skeleton-block h-3.5 w-24" />
        <div className="hidden flex-1 md:block">
          <div className="skeleton-block h-3.5 w-32" />
        </div>
        <div className="skeleton-block h-3.5 w-20" />
      </div>
      {Array.from({ length: rows }).map((_, index) => (
        <div key={index} className="flex items-center gap-4 border-b border-line/60 px-4 py-4 last:border-b-0">
          <div className="flex-1 space-y-2">
            <div className="skeleton-block h-3.5 w-2/3" />
            <div className="skeleton-block h-3 w-1/3" />
          </div>
          <div className="skeleton-block h-5 w-20 rounded-full" />
          <div className="skeleton-block hidden h-5 w-16 rounded-full md:block" />
          {hasActions ? <div className="skeleton-block h-7 w-16" /> : null}
        </div>
      ))}
    </div>
  );
}

/**
 * Data collection table that becomes stacked cards below md instead of forcing horizontal
 * scrolling. Includes real <table> semantics, caption, scope="col", aria-sort, labelled row
 * selection, loading/empty/error/partial states and card fallback for phones.
 */
export function ResponsiveDataTable<T>({
  columns,
  rows,
  rowKey,
  caption,
  loading = false,
  error,
  onRetry,
  empty,
  filteredEmpty,
  sort,
  onSortChange,
  selectable = false,
  selectedKeys,
  onSelectionChange,
  rowActions,
  actionsHeader = "Actions",
  rowClassName,
  density = "comfortable",
  footer,
  partial = false,
  partialNote,
  skeletonRows = 5,
  className,
}: ResponsiveDataTableProps<T>) {
  const selectAllRef = useRef<HTMLInputElement>(null);
  const selectedSet = new Set(selectedKeys ?? []);
  const rowIds = rows.map((row, index) => String(rowKey(row, index)));
  const selectedOnPage = rowIds.filter((id) => selectedSet.has(id));
  const allSelected = rowIds.length > 0 && selectedOnPage.length === rowIds.length;
  const someSelected = selectedOnPage.length > 0 && !allSelected;

  useEffect(() => {
    if (selectAllRef.current) selectAllRef.current.indeterminate = someSelected;
  }, [someSelected]);

  const toggleRow = (id: string) => {
    if (!onSelectionChange) return;
    if (selectedSet.has(id)) onSelectionChange((selectedKeys ?? []).filter((key) => key !== id));
    else onSelectionChange([...(selectedKeys ?? []), id]);
  };

  const toggleAll = () => {
    if (!onSelectionChange) return;
    if (allSelected) {
      onSelectionChange((selectedKeys ?? []).filter((key) => !rowIds.includes(key)));
    } else {
      onSelectionChange(Array.from(new Set([...(selectedKeys ?? []), ...rowIds])));
    }
  };

  if (loading && rows.length === 0) {
    return (
      <div role="status" aria-busy="true" className={className}>
        <span className="sr-only">Loading table…</span>
        <div className="hidden md:block">
          <SkeletonTable rows={skeletonRows} hasActions={Boolean(rowActions)} />
        </div>
        <div className="flex flex-col gap-3 md:hidden" aria-hidden="true">
          {Array.from({ length: Math.min(skeletonRows, 4) }).map((_, index) => (
            <div key={index} className="rounded-card border border-line bg-glass-1 p-4">
              <div className="skeleton-block h-4 w-2/3" />
              <div className="mt-3 flex justify-between gap-4">
                <div className="skeleton-block h-3 w-16" />
                <div className="skeleton-block h-3 w-20" />
              </div>
              <div className="mt-2.5 flex justify-between gap-4">
                <div className="skeleton-block h-3 w-14" />
                <div className="skeleton-block h-3 w-24" />
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (error && rows.length === 0) {
    return <ErrorState error={error} onRetry={onRetry} className={className} />;
  }

  if (!loading && rows.length === 0) {
    return (
      <div className={className}>
        {empty ?? (
          <EmptyState
            title="Nothing to show yet"
            description="When there is data for this view, it will appear here."
            action={filteredEmpty ?? null}
          />
        )}
      </div>
    );
  }

  const cellPadding = density === "compact" ? "py-2.5" : "py-3.5";
  const alignClass = (align?: DataTableColumn<T>["align"]) =>
    align === "right" ? "text-right" : align === "center" ? "text-center" : "text-left";
  const mobileLabelFor = (column: DataTableColumn<T>) =>
    column.mobileLabel ?? (typeof column.header === "string" ? column.header : column.key);

  return (
    <div className={className}>
      {partial ? (
        <p role="status" className="mb-3 rounded-control border border-line bg-glass-1 px-3.5 py-2.5 text-[13px] leading-5 text-fg-2">
          {partialNote ?? "Some data in this table could not be loaded. Visible rows are complete for the columns shown."}
        </p>
      ) : null}
      {error && rows.length > 0 ? <ErrorState error={error} onRetry={onRetry} compact className="mb-3" /> : null}

      {selectable ? (
        <p className="sr-only" role="status" aria-live="polite">
          {selectedOnPage.length > 0 ? `${selectedOnPage.length} rows selected on this page` : ""}
        </p>
      ) : null}

      {/* Desktop / tablet table */}
      <div className="hidden overflow-hidden rounded-card border border-line bg-glass-1 md:block">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <caption className="sr-only">{caption}</caption>
            <thead>
              <tr>
                {selectable ? (
                  <th scope="col" className="w-11 border-b border-line bg-[var(--bg-solid)] px-4 py-3">
                    <input
                      ref={selectAllRef}
                      type="checkbox"
                      checked={allSelected}
                      onChange={toggleAll}
                      aria-label={allSelected ? "Deselect all rows on this page" : "Select all rows on this page"}
                    />
                  </th>
                ) : null}
                {columns.map((column) => {
                  const activeDirection = sort && column.sortKey && sort.key === column.sortKey ? sort.direction : null;
                  const sortable = Boolean(column.sortKey && onSortChange);
                  const ariaSort = sortable
                    ? activeDirection === "asc"
                      ? "ascending"
                      : activeDirection === "desc"
                        ? "descending"
                        : "none"
                    : undefined;
                  return (
                    <th
                      key={column.key}
                      scope="col"
                      aria-sort={ariaSort as "ascending" | "descending" | "none" | undefined}
                      className={cn(
                        "whitespace-nowrap border-b border-line bg-[var(--bg-solid)] px-4 py-3 text-xs font-semibold tracking-wide text-fg-3",
                        alignClass(column.align),
                        column.hideBelow && HIDE_BELOW_CLASS[column.hideBelow],
                        column.headerClassName,
                      )}
                    >
                      {sortable ? (
                        <button
                          type="button"
                          onClick={() => onSortChange?.(column.sortKey as string)}
                          className={cn(
                            "inline-flex items-center gap-1.5 rounded-sm text-xs font-semibold tracking-wide text-fg-3 hover:text-fg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]",
                            activeDirection && "text-fg",
                          )}
                        >
                          <span>{column.header}</span>
                          {activeDirection === "asc" ? (
                            <ArrowUp aria-hidden="true" className="h-3.5 w-3.5" />
                          ) : activeDirection === "desc" ? (
                            <ArrowDown aria-hidden="true" className="h-3.5 w-3.5" />
                          ) : (
                            <ArrowUpDown aria-hidden="true" className="h-3.5 w-3.5 opacity-60" />
                          )}
                        </button>
                      ) : (
                        column.header
                      )}
                    </th>
                  );
                })}
                {rowActions ? (
                  <th scope="col" className="whitespace-nowrap border-b border-line bg-[var(--bg-solid)] px-4 py-3 text-right text-xs font-semibold tracking-wide text-fg-3">
                    {actionsHeader}
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, index) => {
                const id = rowIds[index];
                const isSelected = selectedSet.has(id);
                return (
                  <tr
                    key={id}
                    className={cn(
                      "border-b border-line/70 align-top transition-colors last:border-b-0 hover:bg-glass-2/60",
                      isSelected && "bg-accent-soft",
                      rowClassName?.(row),
                    )}
                  >
                    {selectable ? (
                      <td className={cn("px-4 align-middle", cellPadding)}>
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={() => toggleRow(id)}
                          aria-label={`Select row ${index + 1}${isSelected ? " (selected)" : ""}`}
                        />
                      </td>
                    ) : null}
                    {columns.map((column) => (
                      <td
                        key={column.key}
                        className={cn(
                          "px-4 text-fg-2",
                          cellPadding,
                          alignClass(column.align),
                          column.hideBelow && HIDE_BELOW_CLASS[column.hideBelow],
                          column.className,
                        )}
                      >
                        {column.cell(row, index)}
                      </td>
                    ))}
                    {rowActions ? (
                      <td className={cn("px-4", cellPadding)}>
                        <div className="flex flex-wrap items-center justify-end gap-1.5">{rowActions(row)}</div>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Mobile cards (< md) */}
      <ul className="flex flex-col gap-3 md:hidden" aria-label={caption}>
        {rows.map((row, index) => {
          const id = rowIds[index];
          const isSelected = selectedSet.has(id);
          const mobileColumns = columns.filter((column) => !column.hideOnMobile);
          return (
            <li
              key={id}
              className={cn(
                "rounded-card border border-line bg-glass-1 p-4",
                isSelected && "border-[var(--accent)]",
                rowClassName?.(row),
              )}
            >
              {selectable ? (
                <label className="mb-2 flex min-h-8 cursor-pointer items-center gap-2 text-[13px] text-fg-2">
                  <input type="checkbox" checked={isSelected} onChange={() => toggleRow(id)} />
                  <span>Select item {index + 1}</span>
                </label>
              ) : null}
              <dl className="flex flex-col">
                {mobileColumns.map((column) => {
                  const label = mobileLabelFor(column);
                  return column.mobileFull ? (
                    <div key={column.key} className="border-b border-line/60 py-2.5 first:pt-0 last:border-b-0">
                      <dt className="text-xs font-medium tracking-wide text-fg-3">{label}</dt>
                      <dd className="mt-1.5 min-w-0 break-words text-sm text-fg-2">{column.cell(row, index)}</dd>
                    </div>
                  ) : (
                    <div key={column.key} className="flex items-start justify-between gap-3 border-b border-line/60 py-2 last:border-b-0">
                      <dt className="shrink-0 pt-0.5 text-xs font-medium tracking-wide text-fg-3">{label}</dt>
                      <dd className="min-w-0 break-words text-right text-sm text-fg-2">{column.cell(row, index)}</dd>
                    </div>
                  );
                })}
              </dl>
              {rowActions ? (
                <div className="mt-3 flex flex-wrap justify-end gap-2 border-t border-line/60 pt-3">{rowActions(row)}</div>
              ) : null}
            </li>
          );
        })}
      </ul>

      {footer ? <div className="mt-3">{footer}</div> : null}
    </div>
  );
}
