use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::{Duration, Instant};

use anyhow::Context;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Widget};
use ratatui::{DefaultTerminal, Frame};
use sysinfo::Pid;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::error::AppResult;
use crate::process::{ProcessCatalog, ProcessRecord};

const TABLE_COLUMN_SPACING: u16 = 2;
const SEL_WIDTH: u16 = 5;
const PID_WIDTH: u16 = 7;
const CPU_WIDTH: u16 = 8;
const MEMORY_WIDTH: u16 = 10;
const APP_MIN_WIDTH: u16 = 12;
const APP_MAX_WIDTH: u16 = 22;
const PROCESS_MIN_WIDTH: u16 = 20;
const PROCESS_MAX_WIDTH: u16 = 42;
const PORTS_MIN_WIDTH: u16 = 8;
const PORTS_MAX_WIDTH: u16 = 18;
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

pub fn pick_interactive(catalog: &mut ProcessCatalog, verbose: bool) -> AppResult<BTreeSet<Pid>> {
    let records = catalog.process_records();
    if records.is_empty() {
        return Ok(BTreeSet::new());
    }

    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(std::io::stdout(), LeaveAlternateScreen);
        let mut stdout = std::io::stdout();
        let _ = execute!(stdout, crossterm::cursor::Show);
        original_hook(info);
    }));

    let mut guard = TerminalGuard::enter().context("interactive mode failed")?;
    let result = run_app(
        guard.terminal_mut(),
        records,
        verbose,
        catalog.discovery_warnings(),
        catalog,
    );
    guard.restore().context("failed to restore terminal")?;

    result.map(|state| state.selected_pids().into_iter().collect::<BTreeSet<_>>())
}

fn run_app(
    terminal: &mut DefaultTerminal,
    records: Vec<ProcessRecord>,
    verbose: bool,
    warnings: Vec<String>,
    catalog: &mut ProcessCatalog,
) -> AppResult<AppState> {
    let mut state = AppState::new(records, verbose);
    state.discovery_warning = warnings.into_iter().next();
    drain_pending_events()?;
    let mut last_refresh = Instant::now();

    loop {
        if last_refresh.elapsed() >= REFRESH_INTERVAL {
            last_refresh = Instant::now();
            catalog.refresh_interactive();
            state.replace_records(catalog.process_records(), catalog.discovery_warnings());
        }
        terminal
            .draw(|frame| draw(frame, &mut state))
            .context("failed to draw interactive UI")?;

        let poll_timeout = REFRESH_INTERVAL
            .saturating_sub(last_refresh.elapsed())
            .min(Duration::from_millis(200));
        if event::poll(poll_timeout).context("failed to read terminal events")?
            && let Event::Key(key) = event::read().context("failed to read key event")?
            && handle_key_event(&mut state, key)
        {
            return Ok(state);
        }
    }
}

struct TerminalGuard {
    terminal: Option<DefaultTerminal>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let terminal = ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(stdout))?;
        Ok(Self {
            terminal: Some(terminal),
        })
    }

    fn terminal_mut(&mut self) -> &mut DefaultTerminal {
        self.terminal.as_mut().expect("terminal already restored")
    }

    fn restore(&mut self) -> io::Result<()> {
        if let Some(mut terminal) = self.terminal.take() {
            disable_raw_mode()?;
            execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
            terminal.show_cursor()?;
        }
        Ok(())
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn drain_pending_events() -> AppResult<()> {
    while event::poll(Duration::from_millis(0)).context("failed to drain terminal events")? {
        let _ = event::read().context("failed to read terminal event")?;
    }
    Ok(())
}

fn handle_key_event(state: &mut AppState, key: KeyEvent) -> bool {
    if key.kind != KeyEventKind::Press {
        return false;
    }

    match key.code {
        KeyCode::Esc => {
            state.cancelled = true;
            true
        }
        KeyCode::Enter => !state.selected.is_empty(),
        KeyCode::F(1) => {
            state.set_sort_mode(SortMode::Cpu);
            false
        }
        KeyCode::F(2) => {
            state.set_sort_mode(SortMode::Memory);
            false
        }
        KeyCode::F(3) => {
            state.set_sort_mode(SortMode::Name);
            false
        }
        KeyCode::Tab => {
            state.toggle_search_mode();
            false
        }
        KeyCode::Up => {
            state.move_up();
            false
        }
        KeyCode::Down => {
            state.move_down();
            false
        }
        KeyCode::PageUp => {
            state.page_up();
            false
        }
        KeyCode::PageDown => {
            state.page_down();
            false
        }
        KeyCode::Home => {
            state.jump_to_start();
            false
        }
        KeyCode::End => {
            state.jump_to_end();
            false
        }
        KeyCode::Char(' ') => {
            state.toggle_current();
            false
        }
        KeyCode::Backspace => {
            state.pop_query();
            false
        }
        KeyCode::Char('a') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            state.select_all_filtered();
            false
        }
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            state.cancelled = true;
            true
        }
        KeyCode::Char(ch)
            if !key.modifiers.contains(KeyModifiers::CONTROL)
                && !key.modifiers.contains(KeyModifiers::ALT) =>
        {
            state.push_query(ch);
            false
        }
        _ => false,
    }
}

fn draw(frame: &mut Frame<'_>, state: &mut AppState) {
    let area = frame.area();
    if area.height < 7 || area.width < 36 {
        let msg = format!(
            "Window too small ({}x{}). Need at least 36x7.",
            area.width, area.height
        );
        let text = Paragraph::new(msg).style(Style::default().fg(Color::Yellow));
        frame.render_widget(text, area);
        return;
    }

    let show_details = area.height >= 16;
    let help_height = if area.height >= 12 { 2 } else { 1 };

    let vertical = if show_details {
        Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(4),
            Constraint::Length(help_height),
        ])
    } else {
        Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(4),
            Constraint::Length(help_height),
        ])
    };

    let areas = vertical.split(area);
    let search_area = areas[0];
    let table_area = areas[1];
    let (detail_area, help_area) = if show_details {
        (Some(areas[2]), areas[3])
    } else {
        (None, areas[2])
    };

    render_search(frame, search_area, state);
    render_table(frame, table_area, state);
    if let Some(detail_area) = detail_area {
        render_detail(frame, detail_area, state);
    }
    render_help(frame, help_area, state);
}

fn render_search(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let title = format!(
        " Search [{}] {} ",
        state.search_mode.label(),
        if state.query.is_empty() {
            "(Tab to switch)"
        } else {
            ""
        }
    );
    let mut block = Block::bordered()
        .title(title)
        .border_style(Style::default().fg(Color::Cyan));
    if let Some(warning) = &state.discovery_warning {
        block = block.title_bottom(Line::from(warning.as_str()).yellow());
    }
    let input = Paragraph::new(state.query.clone()).block(block);
    frame.render_widget(input, area);
}

fn render_table(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.sync_table_state();

    let filtered_records = state.filtered_records();
    let width = area.width;

    let (header, widths, column_spacing, rows) = if width >= 90 {
        // Full Tier (>= 90 columns)
        let header = Row::new([
            Cell::from("Sel"),
            Cell::from("PID"),
            Cell::from("App"),
            Cell::from("Process"),
            Cell::from(format!("{:>6}", "CPU")),
            Cell::from("Memory"),
            Cell::from("Ports"),
        ])
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .height(1);

        let widths = compute_table_widths(&filtered_records, state.verbose, width);
        let app_width = constraint_length(widths[2]);
        let process_width = constraint_length(widths[3]);

        let rows = filtered_records.into_iter().map(|record| {
            let selected = if state.is_selected(record.pid) {
                "[x]"
            } else {
                "[ ]"
            };

            let process_name = if state.verbose && !record.cmd.is_empty() {
                format!("{} | {}", record.name, truncate(&record.cmd, 48))
            } else {
                record.name.clone()
            };

            let cpu_style = cpu_style(record.cpu_usage);
            let mem_style = memory_style(record.memory_bytes);
            let truncated_app = truncate(&record.app_name, app_width);
            let truncated_proc = truncate(&process_name, process_width);
            let wrapped_ports = format_ports_inline(&record.ports);

            Row::new([
                Cell::from(selected),
                Cell::from(record.pid.as_u32().to_string()),
                Cell::from(truncated_app),
                Cell::from(truncated_proc),
                Cell::from(format!("{:>5.1}%", record.cpu_usage)).style(cpu_style),
                Cell::from(format_memory(record.memory_bytes)).style(mem_style),
                Cell::from(wrapped_ports),
            ])
            .height(1)
        });

        (
            header,
            widths.to_vec(),
            TABLE_COLUMN_SPACING,
            rows.collect::<Vec<_>>(),
        )
    } else if width >= 70 {
        // Standard Tier (70..90 columns): Fold Ports
        let header = Row::new([
            Cell::from("Sel"),
            Cell::from("PID"),
            Cell::from("App"),
            Cell::from("Process"),
            Cell::from(format!("{:>5}", "CPU")),
            Cell::from("Mem"),
        ])
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .height(1);

        let sel_w = 4_u16;
        let pid_w = 6_u16;
        let cpu_w = 6_u16;
        let mem_w = 7_u16;
        let spacing = 1_u16;
        let overhead = sel_w + pid_w + cpu_w + mem_w + spacing * 5 + 2;
        let flex = width.saturating_sub(overhead);
        let app_w = (flex * 35 / 100).max(8);
        let proc_w = flex.saturating_sub(app_w).max(12);

        let widths = vec![
            Constraint::Length(sel_w),
            Constraint::Length(pid_w),
            Constraint::Length(app_w),
            Constraint::Length(proc_w),
            Constraint::Length(cpu_w),
            Constraint::Length(mem_w),
        ];

        let rows = filtered_records.into_iter().map(|record| {
            let selected = if state.is_selected(record.pid) {
                "[x]"
            } else {
                "[ ]"
            };

            Row::new([
                Cell::from(selected),
                Cell::from(record.pid.as_u32().to_string()),
                Cell::from(truncate(&record.app_name, app_w as usize)),
                Cell::from(truncate(&record.name, proc_w as usize)),
                Cell::from(format!("{:>5.1}%", record.cpu_usage))
                    .style(cpu_style(record.cpu_usage)),
                Cell::from(format_memory(record.memory_bytes))
                    .style(memory_style(record.memory_bytes)),
            ])
            .height(1)
        });

        (header, widths, spacing, rows.collect::<Vec<_>>())
    } else if width >= 50 {
        // Compact Tier (50..70 columns): Fold Ports and App
        let header = Row::new([
            Cell::from("Sel"),
            Cell::from("PID"),
            Cell::from("Process"),
            Cell::from(format!("{:>5}", "CPU")),
            Cell::from("Mem"),
        ])
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .height(1);

        let sel_w = 4_u16;
        let pid_w = 6_u16;
        let cpu_w = 6_u16;
        let mem_w = 7_u16;
        let spacing = 1_u16;
        let overhead = sel_w + pid_w + cpu_w + mem_w + spacing * 4 + 2;
        let proc_w = width.saturating_sub(overhead).max(10);

        let widths = vec![
            Constraint::Length(sel_w),
            Constraint::Length(pid_w),
            Constraint::Length(proc_w),
            Constraint::Length(cpu_w),
            Constraint::Length(mem_w),
        ];

        let rows = filtered_records.into_iter().map(|record| {
            let selected = if state.is_selected(record.pid) {
                "[x]"
            } else {
                "[ ]"
            };

            Row::new([
                Cell::from(selected),
                Cell::from(record.pid.as_u32().to_string()),
                Cell::from(truncate(&record.name, proc_w as usize)),
                Cell::from(format!("{:>5.1}%", record.cpu_usage))
                    .style(cpu_style(record.cpu_usage)),
                Cell::from(format_memory(record.memory_bytes))
                    .style(memory_style(record.memory_bytes)),
            ])
            .height(1)
        });

        (header, widths, spacing, rows.collect::<Vec<_>>())
    } else {
        // Minimal Tier (< 50 columns): Core info only
        let header = Row::new([
            Cell::from("S"),
            Cell::from("PID"),
            Cell::from("Process"),
            Cell::from("CPU"),
        ])
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .height(1);

        let sel_w = 3_u16;
        let pid_w = 6_u16;
        let cpu_w = 6_u16;
        let spacing = 1_u16;
        let overhead = sel_w + pid_w + cpu_w + spacing * 3 + 2;
        let proc_w = width.saturating_sub(overhead).max(8);

        let widths = vec![
            Constraint::Length(sel_w),
            Constraint::Length(pid_w),
            Constraint::Length(proc_w),
            Constraint::Length(cpu_w),
        ];

        let rows = filtered_records.into_iter().map(|record| {
            let selected = if state.is_selected(record.pid) {
                "*"
            } else {
                " "
            };

            Row::new([
                Cell::from(selected),
                Cell::from(record.pid.as_u32().to_string()),
                Cell::from(truncate(&record.name, proc_w as usize)),
                Cell::from(format!("{:>5.1}%", record.cpu_usage))
                    .style(cpu_style(record.cpu_usage)),
            ])
            .height(1)
        });

        (header, widths, spacing, rows.collect::<Vec<_>>())
    };

    let table = Table::new(rows, widths)
        .column_spacing(column_spacing)
        .header(header)
        .row_highlight_style(
            Style::default()
                .bg(Color::Rgb(24, 34, 54))
                .add_modifier(Modifier::BOLD),
        )
        .block(
            Block::default()
                .title(format!(
                    " Processes (refresh: {}s) ",
                    REFRESH_INTERVAL.as_secs()
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Blue)),
        );

    frame.render_stateful_widget(table, area, &mut state.table_state);

    if state.filtered_indexes.is_empty() {
        frame.render_widget(Clear, centered_rect(50, 10, area));
        frame.render_widget(EmptyState, centered_rect(50, 10, area));
    }
}

fn render_help(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.height == 0 || area.width == 0 {
        return;
    }

    let total = state.filtered_records().len();
    let selected = state.selected.len();
    let sort = state.sort_mode.label();
    let search = state.search_mode.label();

    let spans = if area.width >= 100 {
        vec![
            "F1".cyan().bold(),
            " CPU ".dark_gray(),
            "F2".cyan().bold(),
            " Mem ".dark_gray(),
            "F3".cyan().bold(),
            " Name ".dark_gray(),
            "Space".cyan().bold(),
            " toggle ".dark_gray(),
            "Ctrl+A".cyan().bold(),
            " all ".dark_gray(),
            "Tab".cyan().bold(),
            " mode ".dark_gray(),
            "Enter".green().bold(),
            " kill ".dark_gray(),
            "Esc".yellow().bold(),
            " exit ".dark_gray(),
            format!("| Sort:{sort}  Mode:{search}  [{selected}/{total}]").white(),
        ]
    } else if area.width >= 65 {
        vec![
            "Space".cyan().bold(),
            " sel ".dark_gray(),
            "Enter".green().bold(),
            " kill ".dark_gray(),
            "Tab".cyan().bold(),
            " mode ".dark_gray(),
            "Esc".yellow().bold(),
            " exit ".dark_gray(),
            format!("| Sort:{sort} [{selected}/{total}]").white(),
        ]
    } else {
        vec![
            "Space".cyan().bold(),
            " sel ".dark_gray(),
            "Enter".green().bold(),
            " kill ".dark_gray(),
            "Esc".yellow().bold(),
            " exit".dark_gray(),
        ]
    };

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_detail(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let block = Block::default()
        .title(" Details ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Blue));

    let inner_width = area.width.saturating_sub(2) as usize;

    let content = match state.current_record() {
        Some(record) => {
            let ports = format_ports_inline(&record.ports);
            let line1 = Line::from(vec![
                "App ".dark_gray(),
                record.app_name.as_str().white().bold(),
                "  Process ".dark_gray(),
                record.name.as_str().white(),
                "  PID ".dark_gray(),
                record.pid.as_u32().to_string().cyan(),
                "  CPU ".dark_gray(),
                format!("{:.1}%", record.cpu_usage).fg(cpu_color(record.cpu_usage)),
                "  Memory ".dark_gray(),
                format_memory(record.memory_bytes).fg(memory_color(record.memory_bytes)),
                "  Ports ".dark_gray(),
                ports.white(),
            ]);
            let cmd_text = if record.cmd.is_empty() {
                "Command: -".to_string()
            } else {
                format!(
                    "Command: {}",
                    truncate(&record.cmd, inner_width.saturating_sub(9))
                )
            };
            vec![line1, Line::from(cmd_text.dark_gray())]
        }
        None => vec![Line::from("No process selected".dark_gray())],
    };

    frame.render_widget(Paragraph::new(content).block(block), area);
}

fn centered_rect(horizontal: u16, vertical: u16, area: Rect) -> Rect {
    let vertical_layout = Layout::vertical([
        Constraint::Percentage((100 - vertical) / 2),
        Constraint::Percentage(vertical),
        Constraint::Percentage((100 - vertical) / 2),
    ]);
    let [_, middle, _] = vertical_layout.areas(area);
    let horizontal_layout = Layout::horizontal([
        Constraint::Percentage((100 - horizontal) / 2),
        Constraint::Percentage(horizontal),
        Constraint::Percentage((100 - horizontal) / 2),
    ]);
    let [_, center, _] = horizontal_layout.areas(middle);
    center
}

fn cpu_style(cpu: f32) -> Style {
    Style::default().fg(cpu_color(cpu))
}

fn cpu_color(cpu: f32) -> Color {
    if cpu >= 60.0 {
        Color::Red
    } else if cpu >= 25.0 {
        Color::Yellow
    } else {
        Color::Green
    }
}

fn memory_style(memory: u64) -> Style {
    Style::default().fg(memory_color(memory))
}

fn memory_color(memory: u64) -> Color {
    if memory >= 1_500_000_000 {
        Color::Red
    } else if memory >= 512_000_000 {
        Color::Yellow
    } else {
        Color::Green
    }
}

fn format_ports_inline(ports: &BTreeSet<u16>) -> String {
    if ports.is_empty() {
        return "-".to_string();
    }

    ports
        .iter()
        .take(4)
        .map(|port| format!(":{port}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn format_ports_wrapped(ports: &BTreeSet<u16>) -> String {
    if ports.is_empty() {
        return "-".to_string();
    }

    ports
        .iter()
        .take(4)
        .map(|port| format!(":{port}"))
        .collect::<Vec<_>>()
        .chunks(2)
        .map(|chunk| chunk.join(","))
        .collect::<Vec<_>>()
        .join("\n")
}

fn compute_table_widths(
    records: &[&ProcessRecord],
    verbose: bool,
    total_width: u16,
) -> [Constraint; 7] {
    let reserved = SEL_WIDTH + PID_WIDTH + CPU_WIDTH + MEMORY_WIDTH + 2;
    let spacing = TABLE_COLUMN_SPACING * 6;
    let flexible = total_width.saturating_sub(reserved + spacing);

    let app_target = content_width(
        records
            .iter()
            .map(|record| UnicodeWidthStr::width(record.app_name.as_str())),
        APP_MIN_WIDTH,
        APP_MAX_WIDTH,
    );
    let process_target = content_width(
        records.iter().map(|record| {
            if verbose && !record.cmd.is_empty() {
                UnicodeWidthStr::width(
                    format!("{} | {}", record.name, truncate(&record.cmd, 48)).as_str(),
                )
            } else {
                UnicodeWidthStr::width(record.name.as_str())
            }
        }),
        PROCESS_MIN_WIDTH,
        PROCESS_MAX_WIDTH,
    );
    let ports_target = content_width(
        records
            .iter()
            .map(|record| longest_line_width(&format_ports_wrapped(&record.ports))),
        PORTS_MIN_WIDTH,
        PORTS_MAX_WIDTH,
    );

    let (app_width, process_width, ports_width) = allocate_flexible_widths(
        flexible,
        [
            (APP_MIN_WIDTH, app_target),
            (PROCESS_MIN_WIDTH, process_target),
            (PORTS_MIN_WIDTH, ports_target),
        ],
    );

    [
        Constraint::Length(SEL_WIDTH),
        Constraint::Length(PID_WIDTH),
        Constraint::Length(app_width),
        Constraint::Length(process_width),
        Constraint::Length(CPU_WIDTH),
        Constraint::Length(MEMORY_WIDTH),
        Constraint::Length(ports_width),
    ]
}

fn content_width<I>(lengths: I, min_width: u16, max_width: u16) -> u16
where
    I: Iterator<Item = usize>,
{
    let width = lengths.max().unwrap_or(min_width as usize) as u16;
    width.clamp(min_width, max_width)
}

fn longest_line_width(value: &str) -> usize {
    value.lines().map(UnicodeWidthStr::width).max().unwrap_or(0)
}

fn allocate_flexible_widths(total: u16, specs: [(u16, u16); 3]) -> (u16, u16, u16) {
    let min_total = specs.iter().map(|(min, _)| *min).sum::<u16>();
    if total <= min_total {
        return (specs[0].0, specs[1].0, specs[2].0);
    }

    let mut widths = [specs[0].0, specs[1].0, specs[2].0];
    let targets = [specs[0].1, specs[1].1, specs[2].1];
    let mut remaining = total - min_total;

    loop {
        let mut changed = false;

        for index in 0..widths.len() {
            if remaining == 0 {
                break;
            }

            if widths[index] < targets[index] {
                widths[index] += 1;
                remaining -= 1;
                changed = true;
            }
        }

        if !changed {
            break;
        }
    }

    while remaining > 0 {
        widths[1] += 1;
        remaining -= 1;
    }

    (widths[0], widths[1], widths[2])
}

fn constraint_length(constraint: Constraint) -> usize {
    match constraint {
        Constraint::Length(length) => length as usize,
        _ => 1,
    }
}

#[cfg(test)]
fn wrap_cell_text(value: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }

    let mut lines = Vec::new();
    for raw_line in value.lines() {
        lines.extend(wrap_line(raw_line, width));
    }

    if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n")
    }
}

#[cfg(test)]
fn wrap_line(value: &str, width: usize) -> Vec<String> {
    if value.is_empty() {
        return vec![String::new()];
    }

    let mut lines = Vec::new();
    let mut current = String::new();

    for word in value.split_whitespace() {
        let word_len = UnicodeWidthStr::width(word);

        if current.is_empty() {
            if word_len <= width {
                current.push_str(word);
                continue;
            }

            lines.extend(split_long_word(word, width));
            continue;
        }

        let candidate_len = UnicodeWidthStr::width(current.as_str()) + 1 + word_len;
        if candidate_len <= width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current);
            current = String::new();

            if word_len <= width {
                current.push_str(word);
            } else {
                lines.extend(split_long_word(word, width));
            }
        }
    }

    if !current.is_empty() {
        lines.push(current);
    }

    lines
}

#[cfg(test)]
fn split_long_word(value: &str, width: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut current = String::new();
    let mut current_width = 0;

    for ch in value.chars() {
        let ch_width = UnicodeWidthChar::width(ch).unwrap_or(0);
        if current_width > 0 && current_width + ch_width > width {
            chunks.push(std::mem::take(&mut current));
            current_width = 0;
        }

        current.push(ch);
        current_width += ch_width;

        if current_width >= width {
            chunks.push(std::mem::take(&mut current));
            current_width = 0;
        }
    }

    if !current.is_empty() {
        chunks.push(current);
    }

    chunks
}

fn format_memory(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    let bytes = bytes as f64;
    if bytes >= GB {
        format!("{:.1}G", bytes / GB)
    } else if bytes >= MB {
        format!("{:.1}M", bytes / MB)
    } else if bytes >= KB {
        format!("{:.1}K", bytes / KB)
    } else {
        format!("{:.0}B", bytes)
    }
}

fn truncate(value: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }

    let total_width = UnicodeWidthStr::width(value);
    if total_width <= max_width {
        return value.to_string();
    }

    if max_width == 1 {
        return "~".to_string();
    }

    let mut current_width = 0;
    let mut chars = Vec::new();

    for ch in value.chars() {
        let ch_width = UnicodeWidthChar::width(ch).unwrap_or(0);
        if current_width + ch_width + 1 > max_width {
            let mut result: String = chars.into_iter().collect();
            result.push('~');
            return result;
        }

        chars.push(ch);
        current_width += ch_width;
    }

    let mut result: String = chars.into_iter().collect();
    if UnicodeWidthStr::width(result.as_str()) < max_width {
        result.push('~');
    }
    result
}

#[derive(Default)]
struct EmptyState;

impl Widget for EmptyState {
    fn render(self, area: Rect, buf: &mut Buffer) {
        Paragraph::new("No matching processes")
            .block(Block::bordered().title(" Filter "))
            .render(area, buf);
    }
}

struct AppState {
    discovery_warning: Option<String>,
    records: Vec<ProcessRecord>,
    filtered_indexes: Vec<usize>,
    selected: BTreeSet<Pid>,
    cursor: usize,
    query: String,
    sort_mode: SortMode,
    search_mode: SearchMode,
    verbose: bool,
    cancelled: bool,
    table_state: TableState,
}

impl AppState {
    fn new(records: Vec<ProcessRecord>, verbose: bool) -> Self {
        let filtered_indexes = (0..records.len()).collect::<Vec<_>>();
        let mut table_state = TableState::default();
        table_state.select(Some(0));

        Self {
            discovery_warning: None,
            records,
            filtered_indexes,
            selected: BTreeSet::new(),
            cursor: 0,
            query: String::new(),
            sort_mode: SortMode::Cpu,
            search_mode: SearchMode::Contains,
            verbose,
            cancelled: false,
            table_state,
        }
    }

    fn filtered_records(&self) -> Vec<&ProcessRecord> {
        self.filtered_indexes
            .iter()
            .map(|index| &self.records[*index])
            .collect()
    }

    fn replace_records(&mut self, records: Vec<ProcessRecord>, warnings: Vec<String>) {
        let focused = self
            .current_record()
            .map(|record| (record.pid, record.start_time));
        let previous_cursor = self.cursor;
        let selected_start_times = self
            .records
            .iter()
            .filter(|record| self.selected.contains(&record.pid))
            .map(|record| (record.pid, record.start_time))
            .collect::<BTreeMap<_, _>>();
        let start_times = records
            .iter()
            .map(|record| (record.pid, record.start_time))
            .collect::<BTreeMap<_, _>>();
        self.selected.retain(|pid| {
            selected_start_times
                .get(pid)
                .is_some_and(|start_time| start_times.get(pid) == Some(start_time))
        });
        self.records = records;
        self.discovery_warning = warnings.into_iter().next();
        self.refresh_filter();
        self.cursor = self
            .filtered_indexes
            .iter()
            .position(|index| {
                let record = &self.records[*index];
                Some((record.pid, record.start_time)) == focused
            })
            .unwrap_or(previous_cursor);
        self.sync_table_state();
    }

    fn selected_pids(&self) -> Vec<Pid> {
        if self.cancelled {
            Vec::new()
        } else {
            self.selected.iter().copied().collect()
        }
    }

    fn is_selected(&self, pid: Pid) -> bool {
        self.selected.contains(&pid)
    }

    fn current_record(&self) -> Option<&ProcessRecord> {
        self.filtered_indexes
            .get(self.cursor)
            .map(|index| &self.records[*index])
    }

    fn sync_table_state(&mut self) {
        if self.filtered_indexes.is_empty() {
            self.cursor = 0;
            self.table_state.select(None);
        } else {
            self.cursor = self.cursor.min(self.filtered_indexes.len() - 1);
            self.table_state.select(Some(self.cursor));
        }
    }

    fn move_up(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
        }
    }

    fn move_down(&mut self) {
        if !self.filtered_indexes.is_empty() && self.cursor + 1 < self.filtered_indexes.len() {
            self.cursor += 1;
        }
    }

    fn page_up(&mut self) {
        self.cursor = self.cursor.saturating_sub(10);
    }

    fn page_down(&mut self) {
        if !self.filtered_indexes.is_empty() {
            self.cursor = (self.cursor + 10).min(self.filtered_indexes.len() - 1);
        }
    }

    fn jump_to_start(&mut self) {
        self.cursor = 0;
    }

    fn jump_to_end(&mut self) {
        if !self.filtered_indexes.is_empty() {
            self.cursor = self.filtered_indexes.len() - 1;
        }
    }

    fn toggle_current(&mut self) {
        if let Some(pid) = self.current_pid() {
            if !self.selected.insert(pid) {
                self.selected.remove(&pid);
            }
        }
    }

    fn select_all_filtered(&mut self) {
        let filtered = self
            .filtered_indexes
            .iter()
            .map(|index| self.records[*index].pid)
            .collect::<Vec<_>>();

        if filtered.iter().all(|pid| self.selected.contains(pid)) {
            for pid in filtered {
                self.selected.remove(&pid);
            }
        } else {
            self.selected.extend(filtered);
        }
    }

    fn current_pid(&self) -> Option<Pid> {
        self.filtered_indexes
            .get(self.cursor)
            .map(|index| self.records[*index].pid)
    }

    fn push_query(&mut self, ch: char) {
        self.query.push(ch);
        self.refresh_filter();
    }

    fn pop_query(&mut self) {
        self.query.pop();
        self.refresh_filter();
    }

    fn set_sort_mode(&mut self, sort_mode: SortMode) {
        self.sort_mode = sort_mode;
        self.refresh_filter();
    }

    fn toggle_search_mode(&mut self) {
        self.search_mode = self.search_mode.toggle();
        self.refresh_filter();
    }

    fn refresh_filter(&mut self) {
        let mut matches = self
            .records
            .iter()
            .enumerate()
            .filter_map(|(index, record)| {
                self.search_mode
                    .match_score(record, &self.query)
                    .map(|score| (index, score))
            })
            .collect::<Vec<_>>();

        matches.sort_by(|(left_index, left_score), (right_index, right_score)| {
            let left = &self.records[*left_index];
            let right = &self.records[*right_index];

            let fuzzy_cmp = right_score.cmp(left_score);
            let sort_cmp = self.sort_mode.compare(left, right);

            if self.query.trim().is_empty() {
                sort_cmp.then(left.pid.as_u32().cmp(&right.pid.as_u32()))
            } else {
                fuzzy_cmp
                    .then(sort_cmp)
                    .then(left.pid.as_u32().cmp(&right.pid.as_u32()))
            }
        });

        self.filtered_indexes = matches.into_iter().map(|(index, _)| index).collect();
        self.cursor = 0;
        self.sync_table_state();
    }
}

#[derive(Clone, Copy)]
enum SortMode {
    Cpu,
    Memory,
    Name,
}

impl SortMode {
    fn label(self) -> &'static str {
        match self {
            SortMode::Cpu => "CPU",
            SortMode::Memory => "Memory",
            SortMode::Name => "Name",
        }
    }

    fn compare(self, left: &ProcessRecord, right: &ProcessRecord) -> std::cmp::Ordering {
        match self {
            SortMode::Cpu => right
                .cpu_usage
                .partial_cmp(&left.cpu_usage)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(right.memory_bytes.cmp(&left.memory_bytes))
                .then(left.app_name.cmp(&right.app_name))
                .then(left.name.cmp(&right.name)),
            SortMode::Memory => right
                .memory_bytes
                .cmp(&left.memory_bytes)
                .then(
                    right
                        .cpu_usage
                        .partial_cmp(&left.cpu_usage)
                        .unwrap_or(std::cmp::Ordering::Equal),
                )
                .then(left.app_name.cmp(&right.app_name))
                .then(left.name.cmp(&right.name)),
            SortMode::Name => left
                .app_name
                .cmp(&right.app_name)
                .then(left.name.cmp(&right.name))
                .then(
                    right
                        .cpu_usage
                        .partial_cmp(&left.cpu_usage)
                        .unwrap_or(std::cmp::Ordering::Equal),
                ),
        }
    }
}

#[derive(Clone, Copy)]
enum SearchMode {
    Contains,
    Fuzzy,
}

impl SearchMode {
    fn label(self) -> &'static str {
        match self {
            SearchMode::Contains => "Contains",
            SearchMode::Fuzzy => "Fuzzy",
        }
    }

    fn toggle(self) -> Self {
        match self {
            SearchMode::Contains => SearchMode::Fuzzy,
            SearchMode::Fuzzy => SearchMode::Contains,
        }
    }

    fn match_score(self, record: &ProcessRecord, query: &str) -> Option<i64> {
        match self {
            SearchMode::Contains => contains_match_score(record, query),
            SearchMode::Fuzzy => fuzzy_match_score(record, query),
        }
    }
}

fn contains_match_score(record: &ProcessRecord, query: &str) -> Option<i64> {
    record_match_score(record, query, contains_score)
}

fn contains_score(field: &str, query: &str) -> Option<i64> {
    let haystack = field.to_lowercase();
    let needle = query.to_lowercase();
    haystack.find(&needle).map(|index| {
        let len_bonus = (needle.chars().count() as i64) * 8;
        let start_bonus = 100_i64.saturating_sub(index as i64);
        len_bonus + start_bonus
    })
}

fn fuzzy_match_score(record: &ProcessRecord, query: &str) -> Option<i64> {
    record_match_score(record, query, fuzzy_score)
}

fn record_match_score(
    record: &ProcessRecord,
    query: &str,
    scorer: fn(&str, &str) -> Option<i64>,
) -> Option<i64> {
    if query.trim().is_empty() {
        return Some(0);
    }

    let ports = format_ports_inline(&record.ports);
    let pid = record.pid.as_u32().to_string();

    [
        record.app_name.as_str(),
        record.name.as_str(),
        ports.as_str(),
        pid.as_str(),
    ]
    .into_iter()
    .chain(record.cmd_terms.iter().map(String::as_str))
    .filter_map(|field| scorer(field, query))
    .max()
}

fn fuzzy_score(haystack: &str, needle: &str) -> Option<i64> {
    let haystack = haystack.to_lowercase();
    let needle = needle.to_lowercase();
    let needle_chars = needle.chars().collect::<Vec<_>>();
    if needle_chars.is_empty() {
        return Some(0);
    }

    let haystack_chars = haystack.chars().collect::<Vec<_>>();
    let mut score = 0_i64;
    let mut needle_index = 0_usize;
    let mut consecutive = 0_i64;
    let mut last_match = None;

    for (index, ch) in haystack_chars.iter().enumerate() {
        if needle_index >= needle_chars.len() {
            break;
        }

        if *ch == needle_chars[needle_index] {
            score += 10;

            if index == 0
                || matches!(
                    haystack_chars.get(index.saturating_sub(1)),
                    Some(' ' | '-' | '_' | '/' | '\\' | '.')
                )
            {
                score += 15;
            }

            if let Some(previous) = last_match {
                if index == previous + 1 {
                    consecutive += 1;
                    score += 20 + consecutive * 5;
                } else {
                    consecutive = 0;
                    score -= (index - previous - 1) as i64;
                }
            } else {
                score += 25_i64.saturating_sub(index as i64);
            }

            last_match = Some(index);
            needle_index += 1;
        }
    }

    if needle_index == needle_chars.len() {
        score += (needle_chars.len() as i64) * 8;
        Some(score)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use sysinfo::Pid;

    use super::{
        AppState, SearchMode, SortMode, allocate_flexible_widths, contains_match_score,
        format_memory, format_ports_wrapped, fuzzy_match_score, wrap_cell_text,
    };
    use crate::process::ProcessRecord;

    fn sample_record() -> ProcessRecord {
        let cmd = "chrome.exe --profile".to_string();
        ProcessRecord {
            pid: Pid::from_u32(42),
            start_time: 1,
            app_name: "chrome".to_string(),
            name: "chrome.exe".to_string(),
            cmd_terms: crate::process::searchable_cmd_terms_from_str(&cmd),
            cmd,
            cpu_usage: 12.5,
            memory_bytes: 512 * 1024 * 1024,
            ports: BTreeSet::from([9222]),
        }
    }

    #[test]
    fn fuzzy_filter_matches_app_name_and_ports() {
        let record = sample_record();
        assert!(fuzzy_match_score(&record, "chrm").is_some());
        assert!(fuzzy_match_score(&record, "922").is_some());
        assert!(fuzzy_match_score(&record, "cexe").is_some());
        assert!(fuzzy_match_score(&record, "profile").is_none());
        assert!(fuzzy_match_score(&record, "firefox").is_none());
    }

    #[test]
    fn filter_ignores_path_directories_and_cli_arguments() {
        let cmd = "/Users/super/.local/share/mise/installs/node/26/bin/node \
            /Users/super/.local/share/harness-testkit/claude/node/node_modules/.bin/playwright-mcp \
            --executable-path /Users/super/.local/share/harness-testkit/claude/browsers/chrome"
            .to_string();
        let record = ProcessRecord {
            pid: Pid::from_u32(40244),
            start_time: 1,
            app_name: "node".to_string(),
            name: "node".to_string(),
            cmd_terms: crate::process::searchable_cmd_terms_from_str(&cmd),
            cmd,
            cpu_usage: 0.0,
            memory_bytes: 62 * 1024 * 1024,
            ports: BTreeSet::new(),
        };

        assert!(contains_match_score(&record, "claude").is_none());
        assert!(fuzzy_match_score(&record, "claude").is_none());
        assert!(contains_match_score(&record, "playwright-mcp").is_some());
        assert!(fuzzy_match_score(&record, "pwmcp").is_some());
    }

    #[test]
    fn selector_shows_command_line_in_details_pane() {
        let backend = ratatui::backend::TestBackend::new(100, 20);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        let mut state = AppState::new(vec![sample_record()], false);
        terminal
            .draw(|frame| super::draw(frame, &mut state))
            .unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert!(text.contains("Command: chrome.exe --profile"));
    }

    #[test]
    fn selector_shows_socket_enumeration_failure() {
        let backend = ratatui::backend::TestBackend::new(100, 20);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        let mut state = AppState::new(vec![sample_record()], false);
        state.discovery_warning = Some("ports unavailable: socket enumeration failed".into());
        terminal
            .draw(|frame| super::draw(frame, &mut state))
            .unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert!(text.contains("ports unavailable: socket enumeration failed"));
    }

    #[test]
    fn contains_filter_prefers_literal_substrings() {
        let record = sample_record();
        assert!(contains_match_score(&record, "chrome").is_some());
        assert!(contains_match_score(&record, "922").is_some());
        assert!(contains_match_score(&record, "chrm").is_none());
    }

    #[test]
    fn state_resets_cursor_on_filter_change() {
        let records = vec![sample_record()];
        let mut state = AppState::new(records, false);
        state.push_query('c');
        assert_eq!(state.cursor, 0);
    }

    #[test]
    fn memory_format_uses_human_units() {
        assert_eq!(format_memory(1024), "1.0K");
        assert_eq!(format_memory(1024 * 1024), "1.0M");
    }

    #[test]
    fn wrapped_ports_break_after_every_two_entries() {
        let ports = BTreeSet::from([3000, 3001, 3002]);
        assert_eq!(format_ports_wrapped(&ports), ":3000,:3001\n:3002");
    }

    #[test]
    fn flexible_widths_expand_toward_targets() {
        let widths = allocate_flexible_widths(45, [(12, 18), (20, 30), (8, 14)]);
        assert_eq!(widths, (14, 22, 9));
    }

    #[test]
    fn search_mode_toggles_between_contains_and_fuzzy() {
        assert!(matches!(SearchMode::Contains.toggle(), SearchMode::Fuzzy));
        assert!(matches!(SearchMode::Fuzzy.toggle(), SearchMode::Contains));
    }

    #[test]
    fn sort_mode_switches() {
        let mut second = sample_record();
        second.pid = Pid::from_u32(99);
        second.memory_bytes = 2048;
        second.cpu_usage = 99.0;
        second.app_name = "aaa".to_string();
        let records = vec![sample_record(), second];
        let mut state = AppState::new(records, false);
        state.set_sort_mode(SortMode::Name);
        assert_eq!(
            state
                .current_record()
                .map(|record| record.app_name.as_str()),
            Some("aaa")
        );
    }

    #[test]
    fn ctrl_a_selects_all_filtered_records() {
        let mut second = sample_record();
        second.pid = Pid::from_u32(99);
        second.app_name = "firefox".to_string();
        second.name = "firefox.exe".to_string();
        second.cmd = "firefox.exe".to_string();
        second.cmd_terms = crate::process::searchable_cmd_terms_from_str(&second.cmd);
        let records = vec![sample_record(), second];
        let mut state = AppState::new(records, false);
        state.push_query('c');
        state.select_all_filtered();

        assert_eq!(state.selected.len(), 1);
        assert!(state.selected.contains(&Pid::from_u32(42)));
    }

    #[test]
    fn ctrl_a_toggles_off_when_all_filtered_records_are_selected() {
        let records = vec![sample_record()];
        let mut state = AppState::new(records, false);
        state.select_all_filtered();
        state.select_all_filtered();

        assert!(state.selected.is_empty());
    }

    #[test]
    fn refresh_preserves_search_sort_selection_and_focus_after_reordering() {
        let first = sample_record();
        let mut second = sample_record();
        second.pid = Pid::from_u32(99);
        second.memory_bytes = 1024;
        let mut state = AppState::new(vec![first.clone(), second.clone()], true);
        state.query = "chrm".into();
        state.search_mode = SearchMode::Fuzzy;
        state.set_sort_mode(SortMode::Memory);
        state.move_down();
        state.toggle_current();
        state.discovery_warning = Some("old socket error".into());

        second.memory_bytes = first.memory_bytes * 2;
        second.cpu_usage = 25.0;
        second.ports = BTreeSet::from([8080]);
        let mut newcomer = sample_record();
        newcomer.pid = Pid::from_u32(100);
        state.replace_records(vec![first, second, newcomer], Vec::new());

        assert_eq!(state.query, "chrm");
        assert!(matches!(state.search_mode, SearchMode::Fuzzy));
        assert!(matches!(state.sort_mode, SortMode::Memory));
        assert!(state.verbose);
        assert_eq!(state.current_pid(), Some(Pid::from_u32(99)));
        assert_eq!(state.cursor, 0);
        assert_eq!(state.selected, BTreeSet::from([Pid::from_u32(99)]));
        assert_eq!(state.filtered_records().len(), 3);
        let focused = state.current_record().unwrap();
        assert_eq!(focused.memory_bytes, 1024 * 1024 * 1024);
        assert_eq!(focused.cpu_usage, 25.0);
        assert_eq!(focused.ports, BTreeSet::from([8080]));
        assert!(state.discovery_warning.is_none());
    }

    #[test]
    fn refresh_discards_exited_and_reused_pid_selections() {
        let first = sample_record();
        let mut second = sample_record();
        second.pid = Pid::from_u32(99);
        let mut third = sample_record();
        third.pid = Pid::from_u32(100);
        let mut state = AppState::new(vec![first.clone(), second.clone(), third], false);
        state.select_all_filtered();
        state.jump_to_end();

        second.start_time += 1;
        state.replace_records(vec![first, second], vec!["ports unavailable".into()]);

        assert_eq!(state.selected, BTreeSet::from([Pid::from_u32(42)]));
        assert_eq!(state.records.len(), 2);
        assert_eq!(state.cursor, 1);
        assert_eq!(state.table_state.selected(), Some(1));
        assert_eq!(
            state.discovery_warning.as_deref(),
            Some("ports unavailable")
        );
    }

    #[test]
    fn refresh_handles_empty_list_and_does_not_select_returning_processes() {
        let mut state = AppState::new(vec![sample_record()], false);
        state.select_all_filtered();
        state.replace_records(Vec::new(), Vec::new());

        assert!(state.selected.is_empty());
        assert!(state.current_record().is_none());
        assert_eq!(state.table_state.selected(), None);

        state.replace_records(vec![sample_record()], Vec::new());
        assert!(state.selected.is_empty());
        assert_eq!(state.current_pid(), Some(Pid::from_u32(42)));
        assert_eq!(state.table_state.selected(), Some(0));
    }

    #[test]
    fn cell_text_wraps_across_multiple_lines() {
        assert_eq!(
            wrap_cell_text("Microsoft Edge WebView", 10),
            "Microsoft\nEdge\nWebView"
        );
        assert_eq!(wrap_cell_text("verylongtoken", 4), "very\nlong\ntoke\nn");
    }

    #[test]
    fn truncate_handles_cjk_characters_safely() {
        use super::truncate;
        use unicode_width::UnicodeWidthStr;

        let name = "钉钉办公应用";
        let t1 = truncate(name, 5);
        assert!(UnicodeWidthStr::width(t1.as_str()) <= 5);
        assert_eq!(t1, "钉钉~");

        let t2 = truncate(name, 6);
        assert!(UnicodeWidthStr::width(t2.as_str()) <= 6);

        let t3 = truncate(name, 12);
        assert_eq!(t3, "钉钉办公应用");

        let t4 = truncate("hello world", 6);
        assert_eq!(t4, "hello~");
    }
}
