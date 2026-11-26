use crate::windows::{self, Process, Snapshot};
use eframe::egui::{self, Color32, RichText, Sense};
use quem_ta_na_porta::{matches, Endpoint};
use std::{
    sync::mpsc::{self, Receiver},
    time::Duration,
};
const ACCENT: Color32 = Color32::from_rgb(205, 255, 145);
enum ResultMsg {
    Snapshot(Snapshot),
    End(Result<(), String>),
}
struct App {
    rows: Vec<Endpoint>,
    owners: std::collections::HashMap<u32, Process>,
    warnings: Vec<String>,
    filter: String,
    proto: u8,
    open_only: bool,
    selected: Option<Endpoint>,
    ask: Option<(Endpoint, Process)>,
    job: Option<Receiver<ResultMsg>>,
    message: String,
    loaded: bool,
}
impl App {
    fn new(c: &eframe::CreationContext<'_>) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = Color32::from_rgb(18, 21, 20);
        visuals.window_fill = Color32::from_rgb(29, 33, 31);
        visuals.faint_bg_color = Color32::from_rgb(25, 29, 27);
        visuals.selection.bg_fill = Color32::from_rgb(54, 75, 43);
        visuals.hyperlink_color = ACCENT;
        c.egui_ctx.set_visuals(visuals);
        let mut s = Self {
            rows: vec![],
            owners: Default::default(),
            warnings: vec![],
            filter: String::new(),
            proto: 0,
            open_only: true,
            selected: None,
            ask: None,
            job: None,
            message: String::new(),
            loaded: false,
        };
        s.refresh(&c.egui_ctx);
        s
    }
    fn task(&mut self, c: &egui::Context, f: impl FnOnce() -> ResultMsg + Send + 'static) {
        let (tx, rx) = mpsc::sync_channel(1);
        let c = c.clone();
        std::thread::spawn(move || {
            let _ = tx.send(f());
            c.request_repaint();
        });
        self.job = Some(rx);
    }
    fn refresh(&mut self, c: &egui::Context) {
        if self.job.is_none() {
            self.task(c, || ResultMsg::Snapshot(windows::snapshot()));
        }
    }
}
impl eframe::App for App {
    fn update(&mut self, c: &egui::Context, _: &mut eframe::Frame) {
        if let Some(rx) = &self.job {
            match rx.try_recv() {
                Ok(ResultMsg::Snapshot((rows, owners, warnings))) => {
                    self.job = None;
                    self.loaded = true;
                    if self.selected.is_some_and(|e| {
                        !rows.contains(&e)
                            || self.owners.get(&e.pid).and_then(|p| p.created)
                                != owners.get(&e.pid).and_then(|p| p.created)
                    }) {
                        self.selected = None;
                    }
                    self.rows = rows;
                    self.owners = owners;
                    self.warnings = warnings;
                }
                Ok(ResultMsg::End(result)) => {
                    self.job = None;
                    self.selected = None;
                    self.message = match result {
                        Ok(()) => "O Windows aceitou o encerramento. Atualizando…".into(),
                        Err(e) => e,
                    };
                    self.refresh(c);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.job = None;
                    self.message = "A tarefa foi interrompida. Tente atualizar.".into();
                }
                Err(mpsc::TryRecvError::Empty) => {
                    c.request_repaint_after(Duration::from_millis(120));
                }
            }
        }
        if self.ask.is_none() && c.input(|i| i.key_pressed(egui::Key::F5)) {
            self.refresh(c);
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(&c.style()).inner_margin(egui::Margin::same(22)))
            .show(c, |ui| {
                if self.ask.is_some() {
                    ui.disable();
                }
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("●  LOOPBACK / FERRAMENTAS")
                            .size(11.0)
                            .strong()
                            .color(ACCENT),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new("WINDOWS     /     v0.1").small().weak());
                    });
                });
                ui.add_space(3.0);
                ui.heading(RichText::new("Quem Tá na Porta?").size(30.0).strong());
                ui.label(
                    RichText::new("Descubra qual programa está usando uma porta deste PC.").weak(),
                );
                ui.add_space(19.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.filter)
                            .hint_text("Buscar :3000, pid:42 ou node.exe")
                            .desired_width(240.0),
                    );
                    ui.selectable_value(&mut self.proto, 0, "Tudo");
                    ui.selectable_value(&mut self.proto, 1, "TCP");
                    ui.selectable_value(&mut self.proto, 2, "UDP");
                    if ui
                        .add_enabled(self.job.is_none(), egui::Button::new("Atualizar · F5"))
                        .clicked()
                    {
                        self.message.clear();
                        self.refresh(c);
                    }
                });
                ui.add_space(6.0);
                ui.checkbox(
                    &mut self.open_only,
                    "Só portas abertas (TCP escutando ou UDP vinculado)",
                );
                let filtered: Vec<_> = self
                    .rows
                    .iter()
                    .copied()
                    .filter(|e| {
                        let p = self.owners.get(&e.pid);
                        (!self.open_only || e.listener())
                            && (self.proto == 0 || e.kind.tcp() == (self.proto == 1))
                            && matches(
                                *e,
                                p.map_or("", |p| p.name.as_str()),
                                p.map_or("", |p| p.path.as_str()),
                                &self.filter,
                            )
                    })
                    .collect();
                ui.add_space(7.0);
                ui.label(
                    RichText::new(format!(
                        "{} RESULTADOS  /  {} ENTRADAS{}",
                        filtered.len(),
                        self.rows.len(),
                        if self.job.is_some() {
                            "  ·  Atualizando…"
                        } else {
                            ""
                        }
                    ))
                    .small()
                    .color(ACCENT),
                );
                for e in &self.warnings {
                    ui.colored_label(Color32::LIGHT_YELLOW, e);
                }
                if !self.message.is_empty() {
                    ui.label(&self.message);
                }
                ui.separator();
                let rows_height = (ui.available_height() - 142.0).max(100.0);
                if filtered.is_empty() {
                    ui.label(if !self.loaded {
                        "Lendo portas do Windows…"
                    } else {
                        "Nenhuma porta neste filtro."
                    });
                }
                egui::ScrollArea::vertical()
                    .max_height(rows_height)
                    .auto_shrink([false, false])
                    .show_rows(ui, 28.0, filtered.len(), |ui, visible| {
                        for i in visible {
                            let e = filtered[i];
                            let label = self
                                .owners
                                .get(&e.pid)
                                .map(|p| p.name.as_str())
                                .filter(|v| !v.is_empty())
                                .unwrap_or("Nome indisponível");
                            let line = format!(
                                "{:<4}  {:<25}  PID {:<7}  {}",
                                e.kind.protocol(),
                                e.local.to_string(),
                                e.pid,
                                label
                            );
                            if ui
                                .selectable_label(
                                    self.selected == Some(e),
                                    RichText::new(line).monospace(),
                                )
                                .clicked()
                            {
                                self.selected = Some(e);
                            }
                        }
                    });
                ui.separator();
                if let Some(e) = self.selected {
                    let p = self.owners.get(&e.pid).cloned().unwrap_or_default();
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(if p.name.is_empty() {
                            "Processo"
                        } else {
                            &p.name
                        });
                        ui.label(format!("PID {} · {} · {}", e.pid, e.local, e.state_name()));
                        if let Some(other) = e.remote {
                            ui.weak(format!("Remoto: {other}"));
                        }
                    });
                    ui.add(
                        egui::Label::new(if p.path.is_empty() {
                            "Caminho indisponível."
                        } else {
                            p.path.as_str()
                        })
                        .wrap(),
                    );
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Copiar PID").clicked() {
                            c.copy_text(e.pid.to_string());
                        }
                        if ui
                            .add_enabled(!p.path.is_empty(), egui::Button::new("Copiar caminho"))
                            .clicked()
                        {
                            c.copy_text(p.path.clone());
                        }
                        let can_end = self.job.is_none()
                            && e.pid > 4
                            && e.pid != std::process::id()
                            && p.created.is_some()
                            && !p.path.is_empty();
                        if ui
                            .add_enabled(can_end, egui::Button::new("Encerrar processo…"))
                            .clicked()
                        {
                            self.ask = Some((e, p));
                        }
                    });
                } else {
                    ui.add(
                        egui::Label::new(
                            "Selecione uma porta para ver o processo e copiar o caminho.",
                        )
                        .sense(Sense::hover()),
                    );
                }
            });
        if let Some((e, p)) = self.ask.clone() {
            egui::Window::new("Confirmar encerramento")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(c, |ui| {
                    ui.strong(format!("{} · PID {}", p.name, e.pid));
                    ui.label(format!("Porta selecionada: {}", e.local));
                    ui.label(
                        "É um encerramento forçado. Alterações não salvas podem ser perdidas.",
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Cancelar").clicked() {
                            self.ask = None;
                        }
                        if ui
                            .add_enabled(
                                self.job.is_none(),
                                egui::Button::new(
                                    RichText::new("Encerrar agora").color(Color32::LIGHT_RED),
                                ),
                            )
                            .clicked()
                        {
                            self.ask = None;
                            self.task(c, move || ResultMsg::End(windows::terminate(e, &p)));
                        }
                    });
                });
            if c.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.ask = None;
            }
        }
    }
}
pub fn run() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([950., 650.])
            .with_min_inner_size([570., 480.]),
        ..Default::default()
    };
    eframe::run_native(
        "Quem Tá na Porta?",
        options,
        Box::new(|c| Ok(Box::new(App::new(c)))),
    )
}
