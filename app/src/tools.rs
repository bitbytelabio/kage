//! The tool views and their routing (initial loads, resets, daemon events, "Send to"), for
//! the main window and for tools opened in windows of their own.

use gpui::{prelude::*, *};

use super::{
    Desktop,
    browser::{BrowserView, WindowMode},
    collaborator::CollaboratorView,
    comparer::ComparerView,
    decoder::DecoderView,
    discover::DiscoverView,
    identity::IdentityView,
    intruder::{IntruderView, SavedAttack},
    issue_defs::IssueDefsView,
    live::{Job, ScopeInfo},
    logger::LoggerView,
    organizer::OrganizerView,
    preferences::{Preferences, Tool},
    proxy::ProxyView,
    repeater::{RepeaterView, SavedTab},
    scripts::ScriptsView,
    sequencer::SequencerView,
    shared::{Handoff, ToolEvent},
    sitemap::SiteMapView,
    traffic::Traffic,
};

/// Tools that open in a window of their own. Dashboard and Target are drawn by `Desktop`.
pub(super) const DETACHABLE: [Tool; 13] = [
    Tool::Proxy,
    Tool::Browser,
    Tool::Identity,
    Tool::Intruder,
    Tool::Repeater,
    Tool::Collaborator,
    Tool::Sequencer,
    Tool::Decoder,
    Tool::Comparer,
    Tool::Logger,
    Tool::Organizer,
    Tool::Discover,
    Tool::Scripts,
];

/// Work a closing detached window hands back to the main window.
pub(super) enum Reattached {
    Repeater(Vec<SavedTab>),
    Intruder(Vec<SavedAttack>),
}

impl Reattached {
    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Repeater(tabs) => tabs.is_empty(),
            Self::Intruder(attacks) => attacks.is_empty(),
        }
    }
}

/// One tool view, whichever tool it is.
#[derive(Clone)]
pub(super) enum ToolEntity {
    SiteMap(Entity<SiteMapView>),
    Proxy(Entity<ProxyView>),
    Browser(Entity<BrowserView>),
    Identity(Entity<IdentityView>),
    Intruder(Entity<IntruderView>),
    Repeater(Entity<RepeaterView>),
    Collaborator(Entity<CollaboratorView>),
    Sequencer(Entity<SequencerView>),
    Decoder(Entity<DecoderView>),
    Comparer(Entity<ComparerView>),
    Logger(Entity<LoggerView>),
    Organizer(Entity<OrganizerView>),
    Discover(Entity<DiscoverView>),
    Scripts(Entity<ScriptsView>),
}

fn listen<V: EventEmitter<ToolEvent>>(
    view: &Entity<V>,
    window: &mut Window,
    cx: &mut Context<Desktop>,
) -> Subscription {
    cx.subscribe_in(view, window, |app, from, event: &ToolEvent, window, cx| {
        app.tool_event(Some(from.entity_id()), event, window, cx)
    })
}

impl ToolEntity {
    /// A new view of `tool` in `window`; `None` for Dashboard and Target.
    pub(super) fn new(
        tool: Tool,
        traffic: &Entity<Traffic>,
        prefs: &Preferences,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<Self> {
        Some(match tool {
            Tool::Dashboard | Tool::Target => return None,
            Tool::Proxy => Self::Proxy(cx.new(|cx| {
                ProxyView::new(
                    traffic.clone(),
                    prefs.default_browser.clone(),
                    prefs.intercept.clone(),
                    prefs.history_filter.clone(),
                    window,
                    cx,
                )
            })),
            Tool::Browser => Self::Browser(
                cx.new(|cx| BrowserView::new(prefs.default_browser.clone(), window, cx)),
            ),
            Tool::Identity => Self::Identity(cx.new(|cx| IdentityView::new(window, cx))),
            Tool::Intruder => Self::Intruder(cx.new(|cx| IntruderView::new(window, cx))),
            Tool::Repeater => Self::Repeater(cx.new(|cx| RepeaterView::new(window, cx))),
            Tool::Collaborator => {
                Self::Collaborator(cx.new(|cx| CollaboratorView::new(window, cx)))
            }
            Tool::Sequencer => Self::Sequencer(cx.new(|cx| SequencerView::new(window, cx))),
            Tool::Decoder => Self::Decoder(cx.new(|cx| DecoderView::new(window, cx))),
            Tool::Comparer => Self::Comparer(cx.new(|cx| ComparerView::new(window, cx))),
            Tool::Logger => Self::Logger(cx.new(|cx| LoggerView::new(traffic.clone(), window, cx))),
            Tool::Organizer => Self::Organizer(cx.new(|cx| OrganizerView::new(window, cx))),
            Tool::Discover => Self::Discover(cx.new(|cx| DiscoverView::new(window, cx))),
            Tool::Scripts => Self::Scripts(cx.new(|cx| ScriptsView::new(window, cx))),
        })
    }

    pub(super) fn any_view(&self) -> AnyView {
        match self {
            Self::SiteMap(v) => v.clone().into(),
            Self::Proxy(v) => v.clone().into(),
            Self::Browser(v) => v.clone().into(),
            Self::Identity(v) => v.clone().into(),
            Self::Intruder(v) => v.clone().into(),
            Self::Repeater(v) => v.clone().into(),
            Self::Collaborator(v) => v.clone().into(),
            Self::Sequencer(v) => v.clone().into(),
            Self::Decoder(v) => v.clone().into(),
            Self::Comparer(v) => v.clone().into(),
            Self::Logger(v) => v.clone().into(),
            Self::Organizer(v) => v.clone().into(),
            Self::Discover(v) => v.clone().into(),
            Self::Scripts(v) => v.clone().into(),
        }
    }

    /// Routes the view's `ToolEvent`s (and Identity's panels') to `Desktop` in `window`.
    pub(super) fn subscribe(
        &self,
        window: &mut Window,
        cx: &mut Context<Desktop>,
    ) -> Vec<Subscription> {
        match self {
            Self::SiteMap(v) => vec![listen(v, window, cx)],
            Self::Proxy(v) => vec![listen(v, window, cx)],
            Self::Browser(v) => vec![listen(v, window, cx)],
            Self::Identity(v) => {
                // `ToolEvent` is not `Clone`: the Identity panels' events reach `Desktop`
                // directly.
                let identity = v.read(cx);
                let (personas, recorder, accounts, secrets, passkeys, mail, captcha, authz) = (
                    identity.personas.clone(),
                    identity.recorder.clone(),
                    identity.accounts.clone(),
                    identity.secrets.clone(),
                    identity.passkeys.clone(),
                    identity.mail.clone(),
                    identity.captcha.clone(),
                    identity.authz.clone(),
                );
                vec![
                    listen(v, window, cx),
                    listen(&personas, window, cx),
                    listen(&recorder, window, cx),
                    listen(&accounts, window, cx),
                    listen(&secrets, window, cx),
                    listen(&passkeys, window, cx),
                    listen(&mail, window, cx),
                    listen(&captcha, window, cx),
                    listen(&authz, window, cx),
                ]
            }
            Self::Intruder(v) => vec![listen(v, window, cx)],
            Self::Repeater(v) => vec![listen(v, window, cx)],
            Self::Collaborator(v) => vec![listen(v, window, cx)],
            Self::Sequencer(v) => vec![listen(v, window, cx)],
            Self::Decoder(v) => vec![listen(v, window, cx)],
            Self::Comparer(v) => vec![listen(v, window, cx)],
            Self::Logger(v) => vec![listen(v, window, cx)],
            Self::Organizer(v) => vec![listen(v, window, cx)],
            Self::Discover(v) => vec![listen(v, window, cx)],
            Self::Scripts(v) => vec![listen(v, window, cx)],
        }
    }

    /// Initial loads once the daemon answers.
    pub(super) fn ready(&self, window: &mut Window, cx: &mut App) {
        match self {
            Self::SiteMap(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Proxy(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Browser(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Identity(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Intruder(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Repeater(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Collaborator(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Sequencer(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Organizer(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Discover(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Scripts(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Decoder(v) => v.update(cx, |v, cx| v.ready(window, cx)),
            Self::Logger(v) => v.update(cx, |v, cx| v.ready(cx)),
            _ => (),
        }
    }

    /// Forgets the previous project's data.
    pub(super) fn reset(&self, window: &mut Window, cx: &mut App) {
        match self {
            Self::SiteMap(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Proxy(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Browser(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Identity(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Intruder(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Repeater(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Collaborator(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Sequencer(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Decoder(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Comparer(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Logger(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Organizer(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Discover(v) => v.update(cx, |v, cx| v.reset(window, cx)),
            Self::Scripts(v) => v.update(cx, |v, cx| v.reset(window, cx)),
        }
    }

    /// A daemon event (`Watch`).
    pub(super) fn event(&self, kind: &str, window: &mut Window, cx: &mut App) {
        match (self, kind) {
            (Self::Proxy(v), "held") => v.update(cx, |v, cx| v.intercept_changed(window, cx)),
            (Self::Scripts(v), "tap") => v.update(cx, |v, cx| v.taps_changed(window, cx)),
            (Self::Scripts(v), "environment") => {
                v.update(cx, |v, cx| v.environments_changed(window, cx))
            }
            (Self::Proxy(v), "browser") => v.update(cx, |v, cx| v.profiles_changed(window, cx)),
            (Self::Collaborator(v), "oast") => v.update(cx, |v, cx| v.changed(window, cx)),
            (Self::Organizer(v), "organizer") => v.update(cx, |v, cx| v.changed(window, cx)),
            (Self::Browser(v), "browser") => v.update(cx, |v, cx| v.changed(window, cx)),
            (
                Self::Identity(v),
                "browser" | "browser-record" | "vault-reveal" | "passkey" | "mail" | "captcha",
            ) => v.update(cx, |v, cx| v.event(kind, window, cx)),
            _ => (),
        }
    }

    /// The job list changed (progress, state).
    pub(super) fn jobs(&self, jobs: &[Job], window: &mut Window, cx: &mut App) {
        match self {
            Self::Intruder(v) => v.update(cx, |v, cx| v.jobs(jobs, window, cx)),
            Self::Sequencer(v) => v.update(cx, |v, cx| v.jobs(jobs, window, cx)),
            Self::Discover(v) => v.update(cx, |v, cx| v.jobs(jobs, window, cx)),
            Self::Identity(v) => v.update(cx, |v, cx| v.jobs(jobs, window, cx)),
            Self::Scripts(v) => v.update(cx, |v, cx| v.jobs(jobs, window, cx)),
            Self::SiteMap(v) => v.update(cx, |v, cx| v.jobs(jobs, window, cx)),
            _ => (),
        }
    }

    /// The project scope changed (Proxy's and Site Map's in-scope filters).
    pub(super) fn scope(&self, scope: &ScopeInfo, window: &mut Window, cx: &mut App) {
        match self {
            Self::Proxy(v) => v.update(cx, |v, cx| v.set_scope(scope, cx)),
            Self::SiteMap(v) => v.update(cx, |v, cx| v.set_scope(scope, window, cx)),
            _ => (),
        }
    }

    /// The default browser profile changed (Intercept's Hold menu and Browser's list mark
    /// it).
    pub(super) fn default_browser(&self, name: &str, cx: &mut App) {
        match self {
            Self::Proxy(v) => v.update(cx, |v, cx| v.set_default_browser(name, cx)),
            Self::Browser(v) => v.update(cx, |v, cx| v.set_default_browser(name, cx)),
            _ => (),
        }
    }

    /// Intercept was turned on or off in another Proxy view (`from`): this one reloads its
    /// state.
    pub(super) fn intercept_changed(
        &self,
        from: Option<EntityId>,
        window: &mut Window,
        cx: &mut App,
    ) {
        if let Self::Proxy(v) = self
            && from != Some(v.entity_id())
        {
            v.update(cx, |v, cx| v.intercept_changed(window, cx));
        }
    }

    /// "Toggle intercept": Proxy turns intercept on or off.
    pub(super) fn set_intercept(&self, on: bool, window: &mut Window, cx: &mut App) {
        if let Self::Proxy(v) = self {
            v.update(cx, |v, cx| v.set_intercept(on, window, cx));
        }
    }

    /// Intercept rules or history filter settings another Proxy view (`from`) changed.
    pub(super) fn apply_prefs(
        &self,
        from: Option<EntityId>,
        prefs: &Preferences,
        window: &mut Window,
        cx: &mut App,
    ) {
        if let Self::Proxy(v) = self
            && from != Some(v.entity_id())
        {
            v.update(cx, |v, cx| {
                v.apply_prefs(&prefs.intercept, &prefs.history_filter, window, cx)
            });
        }
    }

    /// Syncs open views' cached [`ViewPrefs`](crate::desktop::preferences::ViewPrefs) (columns, Logger capture query/filter).
    pub(super) fn sync_view_prefs(&self, window: &mut Window, cx: &mut App) {
        match self {
            Self::Proxy(v) => v.update(cx, |v, cx| v.sync_view_prefs(cx)),
            Self::SiteMap(v) => v.update(cx, |v, cx| v.sync_view_prefs(cx)),
            Self::Logger(v) => v.update(cx, |v, cx| v.sync_view_prefs(window, cx)),
            _ => {}
        }
    }

    /// Tabs or attacks a closing detached window hands back to the main window; `None` for
    /// other tools.
    pub(super) fn reattach_items(&self, cx: &App) -> Option<Reattached> {
        match self {
            Self::Repeater(v) => Some(Reattached::Repeater(v.read(cx).saved_tabs(cx))),
            Self::Intruder(v) => Some(Reattached::Intruder(v.read(cx).saved_attacks(cx))),
            _ => None,
        }
    }

    /// "Send to …" this tool.
    pub(super) fn deliver(&self, handoff: Handoff, window: &mut Window, cx: &mut App) {
        match self {
            Self::Repeater(v) => v.update(cx, |v, cx| v.open(handoff, window, cx)),
            Self::Intruder(v) => v.update(cx, |v, cx| v.open(handoff, window, cx)),
            Self::Comparer(v) => v.update(cx, |v, cx| v.add(handoff, window, cx)),
            Self::Organizer(v) => v.update(cx, |v, cx| v.add(handoff, window, cx)),
            Self::Sequencer(v) => v.update(cx, |v, cx| v.add(handoff, window, cx)),
            Self::Decoder(v) => v.update(cx, |v, cx| v.add(handoff, window, cx)),
            Self::Identity(v) => v.update(cx, |v, cx| v.open_authz(handoff, window, cx)),
            Self::Discover(v) => v.update(cx, |v, cx| v.open(handoff, window, cx)),
            Self::Scripts(v) => {
                if let Handoff::Exchange { id, .. } = handoff {
                    v.update(cx, |v, cx| v.suggest_exchange(id, window, cx));
                }
            }
            _ => (),
        }
    }
}

pub(super) struct Views {
    pub sitemap: Entity<SiteMapView>,
    pub issue_defs: Entity<IssueDefsView>,
    proxy: Entity<ProxyView>,
    browser: Entity<BrowserView>,
    identity: Entity<IdentityView>,
    intruder: Entity<IntruderView>,
    repeater: Entity<RepeaterView>,
    collaborator: Entity<CollaboratorView>,
    sequencer: Entity<SequencerView>,
    decoder: Entity<DecoderView>,
    comparer: Entity<ComparerView>,
    logger: Entity<LoggerView>,
    organizer: Entity<OrganizerView>,
    discover: Entity<DiscoverView>,
    scripts: Entity<ScriptsView>,
}

impl Views {
    pub(super) fn new(
        traffic: &Entity<Traffic>,
        prefs: &Preferences,
        window: &mut Window,
        cx: &mut Context<Desktop>,
    ) -> (Self, Vec<Subscription>) {
        let views = Self {
            sitemap: cx.new(|cx| SiteMapView::new(traffic.clone(), window, cx)),
            issue_defs: cx.new(|cx| IssueDefsView::new(window, cx)),
            proxy: cx.new(|cx| {
                ProxyView::new(
                    traffic.clone(),
                    prefs.default_browser.clone(),
                    prefs.intercept.clone(),
                    prefs.history_filter.clone(),
                    window,
                    cx,
                )
            }),
            browser: cx.new(|cx| BrowserView::new(prefs.default_browser.clone(), window, cx)),
            identity: cx.new(|cx| IdentityView::new(window, cx)),
            // Only the main window's Intruder saves its attacks with the project.
            intruder: cx.new(|cx| {
                let mut v = IntruderView::new(window, cx);
                v.set_persist(true);
                v
            }),
            // Only the main window's Repeater saves its tabs with the project.
            repeater: cx.new(|cx| {
                let mut v = RepeaterView::new(window, cx);
                v.set_persist(true);
                v
            }),
            collaborator: cx.new(|cx| CollaboratorView::new(window, cx)),
            sequencer: cx.new(|cx| SequencerView::new(window, cx)),
            decoder: cx.new(|cx| DecoderView::new(window, cx)),
            comparer: cx.new(|cx| ComparerView::new(window, cx)),
            logger: cx.new(|cx| LoggerView::new(traffic.clone(), window, cx)),
            organizer: cx.new(|cx| OrganizerView::new(window, cx)),
            discover: cx.new(|cx| DiscoverView::new(window, cx)),
            scripts: cx.new(|cx| ScriptsView::new(window, cx)),
        };
        let subscriptions = views
            .entities()
            .iter()
            .flat_map(|e| e.subscribe(window, cx))
            .collect();
        (views, subscriptions)
    }

    /// Every tool view, for routing.
    fn entities(&self) -> [ToolEntity; 14] {
        [
            ToolEntity::SiteMap(self.sitemap.clone()),
            ToolEntity::Proxy(self.proxy.clone()),
            ToolEntity::Browser(self.browser.clone()),
            ToolEntity::Identity(self.identity.clone()),
            ToolEntity::Intruder(self.intruder.clone()),
            ToolEntity::Repeater(self.repeater.clone()),
            ToolEntity::Collaborator(self.collaborator.clone()),
            ToolEntity::Sequencer(self.sequencer.clone()),
            ToolEntity::Decoder(self.decoder.clone()),
            ToolEntity::Comparer(self.comparer.clone()),
            ToolEntity::Logger(self.logger.clone()),
            ToolEntity::Organizer(self.organizer.clone()),
            ToolEntity::Discover(self.discover.clone()),
            ToolEntity::Scripts(self.scripts.clone()),
        ]
    }

    /// The main window's view of `tool`.
    fn entity(&self, tool: Tool) -> Option<ToolEntity> {
        Some(match tool {
            Tool::Dashboard | Tool::Target => return None,
            Tool::Proxy => ToolEntity::Proxy(self.proxy.clone()),
            Tool::Browser => ToolEntity::Browser(self.browser.clone()),
            Tool::Identity => ToolEntity::Identity(self.identity.clone()),
            Tool::Intruder => ToolEntity::Intruder(self.intruder.clone()),
            Tool::Repeater => ToolEntity::Repeater(self.repeater.clone()),
            Tool::Collaborator => ToolEntity::Collaborator(self.collaborator.clone()),
            Tool::Sequencer => ToolEntity::Sequencer(self.sequencer.clone()),
            Tool::Decoder => ToolEntity::Decoder(self.decoder.clone()),
            Tool::Comparer => ToolEntity::Comparer(self.comparer.clone()),
            Tool::Logger => ToolEntity::Logger(self.logger.clone()),
            Tool::Organizer => ToolEntity::Organizer(self.organizer.clone()),
            Tool::Discover => ToolEntity::Discover(self.discover.clone()),
            Tool::Scripts => ToolEntity::Scripts(self.scripts.clone()),
        })
    }

    /// The tool's view; `None` for Dashboard and Target, which `Desktop` draws.
    pub(super) fn view(&self, tool: Tool) -> Option<AnyElement> {
        self.entity(tool).map(|e| e.any_view().into_any_element())
    }

    /// Initial loads once the daemon answers.
    pub(super) fn ready(&self, window: &mut Window, cx: &mut App) {
        for e in self.entities() {
            e.ready(window, cx);
        }
        self.issue_defs.update(cx, |v, cx| v.ready(window, cx));
    }

    /// Forgets the previous project's data.
    pub(super) fn reset(&self, window: &mut Window, cx: &mut App) {
        for e in self.entities() {
            e.reset(window, cx);
        }
        self.issue_defs.update(cx, |v, cx| v.reset(window, cx));
    }

    /// "Open browser": starts the default browser profile in the requested window mode.
    pub(super) fn open_browser(&self, mode: WindowMode, window: &mut Window, cx: &mut App) {
        self.browser
            .update(cx, |v, cx| v.open_default(mode, window, cx));
    }

    pub(super) fn show_intercept(&self, window: &mut Window, cx: &mut App) {
        self.proxy.update(cx, |v, cx| v.show_intercept(window, cx));
    }

    pub(super) fn set_intercept(&self, on: bool, window: &mut Window, cx: &mut App) {
        self.proxy
            .update(cx, |v, cx| v.set_intercept(on, window, cx));
    }

    /// Intercept rules or history filter settings a Proxy view (`from`) changed.
    pub(super) fn apply_prefs(
        &self,
        from: Option<EntityId>,
        prefs: &Preferences,
        window: &mut Window,
        cx: &mut App,
    ) {
        ToolEntity::Proxy(self.proxy.clone()).apply_prefs(from, prefs, window, cx);
    }

    /// Syncs open views' cached [`ViewPrefs`](crate::desktop::preferences::ViewPrefs) (columns, Logger capture query/filter).
    pub(super) fn sync_view_prefs(&self, window: &mut Window, cx: &mut App) {
        self.proxy.update(cx, |v, cx| v.sync_view_prefs(cx));
        self.sitemap.update(cx, |v, cx| v.sync_view_prefs(cx));
        self.logger
            .update(cx, |v, cx| v.sync_view_prefs(window, cx));
    }

    /// Intercept was turned on or off in a Proxy view (`from`).
    pub(super) fn intercept_changed(
        &self,
        from: Option<EntityId>,
        window: &mut Window,
        cx: &mut App,
    ) {
        ToolEntity::Proxy(self.proxy.clone()).intercept_changed(from, window, cx);
    }

    /// Selects exchange `id` in Proxy's HTTP history; false when the view does not list it.
    pub(super) fn reveal_exchange(&self, id: &str, window: &mut Window, cx: &mut App) -> bool {
        self.proxy.update(cx, |v, cx| v.reveal(id, window, cx))
    }

    /// Shows stream exchange `id`'s events in Proxy's WebSockets history.
    pub(super) fn open_event_stream(&self, id: &str, window: &mut Window, cx: &mut App) {
        self.proxy
            .update(cx, |v, cx| v.open_event_stream(id, window, cx));
    }

    /// Proxy's HTTP history filtered by `text`.
    pub(super) fn proxy_filter(&self, text: &str, window: &mut Window, cx: &mut App) {
        self.proxy
            .update(cx, |v, cx| v.filter_text(text, window, cx));
    }

    /// Shows Scripts sub-tab `tab`.
    pub(super) fn scripts_tab(&self, tab: usize, cx: &mut App) {
        self.scripts.update(cx, |v, cx| v.select(tab, cx));
    }

    pub(super) fn repeater_tab_names(&self, cx: &App) -> Vec<String> {
        self.repeater.read(cx).tab_names()
    }

    pub(super) fn repeater_activate(&self, ix: usize, window: &mut Window, cx: &mut App) {
        self.repeater.update(cx, |v, cx| v.activate(ix, window, cx));
    }

    /// Shows the results of the attack `job` in Intruder.
    pub(super) fn open_job(&self, job: &Job, window: &mut Window, cx: &mut App) {
        self.intruder
            .update(cx, |v, cx| v.open_job(job, window, cx));
    }

    /// Writes the Repeater tabs not saved yet (quit).
    pub(super) fn flush_repeater(&self, cx: &mut App) {
        self.repeater.update(cx, |v, cx| v.flush(cx));
    }

    /// Writes the Intruder attacks not saved yet (quit).
    pub(super) fn flush_intruder(&self, cx: &mut App) {
        self.intruder.update(cx, |v, cx| v.flush(cx));
    }

    /// Capture on Save As, before the temporary project closes. A failed copy must
    /// leave the user's windows alone.
    pub(super) fn tabs_for_copy(
        &self,
        detached: &[super::Detached],
        cx: &App,
    ) -> (
        Option<super::repeater::SavedTabs>,
        Option<super::intruder::SavedAttacks>,
    ) {
        let mut tabs = Vec::new();
        let mut attacks = Vec::new();
        for window in detached {
            match window.view.reattach_items(cx) {
                Some(Reattached::Repeater(items)) => tabs.extend(items),
                Some(Reattached::Intruder(items)) => attacks.extend(items),
                None => (),
            }
        }
        (
            self.repeater.read(cx).snapshot_for_copy(tabs, cx),
            self.intruder.read(cx).snapshot_for_copy(attacks, cx),
        )
    }

    /// The main window shows items handed back by a detached window that closed.
    pub(super) fn adopt(&self, items: Reattached, window: &mut Window, cx: &mut App) {
        match items {
            Reattached::Repeater(tabs) => {
                self.repeater.update(cx, |v, cx| v.adopt(tabs, window, cx))
            }
            Reattached::Intruder(attacks) => self
                .intruder
                .update(cx, |v, cx| v.adopt(attacks, window, cx)),
        }
    }

    /// The main window saves items handed back by a detached window closed with no window to
    /// show them in (quit, project switch).
    pub(super) fn adopt_unshown(&self, items: Reattached, cx: &mut App) {
        match items {
            Reattached::Repeater(tabs) => {
                self.repeater.update(cx, |v, cx| v.adopt_unshown(tabs, cx))
            }
            Reattached::Intruder(attacks) => self
                .intruder
                .update(cx, |v, cx| v.adopt_unshown(attacks, cx)),
        }
    }

    /// The default browser profile changed (Intercept's Hold menu marks it).
    pub(super) fn default_browser(&self, name: &str, cx: &mut App) {
        for e in self.entities() {
            e.default_browser(name, cx);
        }
    }

    /// The project scope changed.
    pub(super) fn scope(&self, scope: &ScopeInfo, window: &mut Window, cx: &mut App) {
        for e in self.entities() {
            e.scope(scope, window, cx);
        }
    }

    /// A daemon event (`Watch`).
    pub(super) fn event(&self, kind: &str, window: &mut Window, cx: &mut App) {
        for e in self.entities() {
            e.event(kind, window, cx);
        }
    }

    /// The job list changed (progress, state).
    pub(super) fn jobs(&self, jobs: &[Job], window: &mut Window, cx: &mut App) {
        for e in self.entities() {
            e.jobs(jobs, window, cx);
        }
    }

    pub(super) fn deliver(&self, tool: Tool, handoff: Handoff, window: &mut Window, cx: &mut App) {
        if let Some(e) = self.entity(tool) {
            e.deliver(handoff, window, cx);
        }
    }
}
