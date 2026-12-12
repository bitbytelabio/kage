//! The tool views and their routing (initial loads, resets, daemon events, "Send to").

use gpui::{prelude::*, *};

use super::{
    Desktop,
    browser::BrowserView,
    collaborator::CollaboratorView,
    comparer::ComparerView,
    decoder::DecoderView,
    discover::DiscoverView,
    identity::IdentityView,
    intruder::IntruderView,
    live::{Job, ScopeInfo},
    logger::LoggerView,
    organizer::OrganizerView,
    preferences::{Preferences, Tool},
    proxy::ProxyView,
    repeater::RepeaterView,
    sequencer::SequencerView,
    shared::{Handoff, ToolEvent},
    sitemap::SiteMapView,
    traffic::Traffic,
};

pub(super) struct Views {
    pub sitemap: Entity<SiteMapView>,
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
}

fn listen<V: EventEmitter<ToolEvent>>(
    view: &Entity<V>,
    window: &mut Window,
    cx: &mut Context<Desktop>,
) -> Subscription {
    cx.subscribe_in(view, window, |app, _, event: &ToolEvent, window, cx| {
        app.tool_event(event, window, cx)
    })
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
            intruder: cx.new(|cx| IntruderView::new(window, cx)),
            repeater: cx.new(|cx| RepeaterView::new(window, cx)),
            collaborator: cx.new(|cx| CollaboratorView::new(window, cx)),
            sequencer: cx.new(|cx| SequencerView::new(window, cx)),
            decoder: cx.new(|cx| DecoderView::new(window, cx)),
            comparer: cx.new(|cx| ComparerView::new(window, cx)),
            logger: cx.new(|cx| LoggerView::new(traffic.clone(), window, cx)),
            organizer: cx.new(|cx| OrganizerView::new(window, cx)),
            discover: cx.new(|cx| DiscoverView::new(window, cx)),
        };
        // `ToolEvent` is not `Clone`: the Identity panels' events reach `Desktop` directly.
        let identity = views.identity.read(cx);
        let (personas, recorder, accounts, secrets, mail, authz) = (
            identity.personas.clone(),
            identity.recorder.clone(),
            identity.accounts.clone(),
            identity.secrets.clone(),
            identity.mail.clone(),
            identity.authz.clone(),
        );
        let subscriptions = vec![
            listen(&views.sitemap, window, cx),
            listen(&views.proxy, window, cx),
            listen(&views.browser, window, cx),
            listen(&views.identity, window, cx),
            listen(&personas, window, cx),
            listen(&recorder, window, cx),
            listen(&accounts, window, cx),
            listen(&secrets, window, cx),
            listen(&mail, window, cx),
            listen(&authz, window, cx),
            listen(&views.intruder, window, cx),
            listen(&views.repeater, window, cx),
            listen(&views.collaborator, window, cx),
            listen(&views.sequencer, window, cx),
            listen(&views.decoder, window, cx),
            listen(&views.comparer, window, cx),
            listen(&views.logger, window, cx),
            listen(&views.organizer, window, cx),
            listen(&views.discover, window, cx),
        ];
        (views, subscriptions)
    }

    /// The tool's view; `None` for Dashboard and Target, which `Desktop` draws.
    pub(super) fn view(&self, tool: Tool) -> Option<AnyElement> {
        Some(match tool {
            Tool::Dashboard | Tool::Target => return None,
            Tool::Proxy => self.proxy.clone().into_any_element(),
            Tool::Browser => self.browser.clone().into_any_element(),
            Tool::Identity => self.identity.clone().into_any_element(),
            Tool::Intruder => self.intruder.clone().into_any_element(),
            Tool::Repeater => self.repeater.clone().into_any_element(),
            Tool::Collaborator => self.collaborator.clone().into_any_element(),
            Tool::Sequencer => self.sequencer.clone().into_any_element(),
            Tool::Decoder => self.decoder.clone().into_any_element(),
            Tool::Comparer => self.comparer.clone().into_any_element(),
            Tool::Logger => self.logger.clone().into_any_element(),
            Tool::Organizer => self.organizer.clone().into_any_element(),
            Tool::Discover => self.discover.clone().into_any_element(),
        })
    }

    /// Initial loads once the daemon answers.
    pub(super) fn ready(&self, window: &mut Window, cx: &mut App) {
        self.sitemap.update(cx, |v, cx| v.ready(window, cx));
        self.proxy.update(cx, |v, cx| v.ready(window, cx));
        self.browser.update(cx, |v, cx| v.ready(window, cx));
        self.identity.update(cx, |v, cx| v.ready(window, cx));
        self.collaborator.update(cx, |v, cx| v.ready(window, cx));
        self.organizer.update(cx, |v, cx| v.ready(window, cx));
    }

    /// Forgets the previous project's data.
    pub(super) fn reset(&self, window: &mut Window, cx: &mut App) {
        self.sitemap.update(cx, |v, cx| v.reset(window, cx));
        self.proxy.update(cx, |v, cx| v.reset(window, cx));
        self.browser.update(cx, |v, cx| v.reset(window, cx));
        self.identity.update(cx, |v, cx| v.reset(window, cx));
        self.intruder.update(cx, |v, cx| v.reset(window, cx));
        self.repeater.update(cx, |v, cx| v.reset(window, cx));
        self.collaborator.update(cx, |v, cx| v.reset(window, cx));
        self.sequencer.update(cx, |v, cx| v.reset(window, cx));
        self.decoder.update(cx, |v, cx| v.reset(window, cx));
        self.comparer.update(cx, |v, cx| v.reset(window, cx));
        self.logger.update(cx, |v, cx| v.reset(window, cx));
        self.organizer.update(cx, |v, cx| v.reset(window, cx));
        self.discover.update(cx, |v, cx| v.reset(window, cx));
    }

    /// "Open browser": starts the default browser profile.
    pub(super) fn open_browser(&self, window: &mut Window, cx: &mut App) {
        self.browser.update(cx, |v, cx| v.open_default(window, cx));
    }

    /// The default browser profile changed (Intercept's Hold menu marks it).
    pub(super) fn default_browser(&self, name: &str, cx: &mut App) {
        self.proxy
            .update(cx, |v, cx| v.set_default_browser(name, cx));
    }

    /// The project scope changed (Proxy's in-scope history filter).
    pub(super) fn scope(&self, scope: &ScopeInfo, cx: &mut App) {
        self.proxy.update(cx, |v, cx| v.set_scope(scope, cx));
    }

    /// A daemon event (`Watch`).
    pub(super) fn event(&self, kind: &str, window: &mut Window, cx: &mut App) {
        match kind {
            "held" => self
                .proxy
                .update(cx, |v, cx| v.intercept_changed(window, cx)),
            "oast" => self.collaborator.update(cx, |v, cx| v.changed(window, cx)),
            "browser" => {
                self.browser.update(cx, |v, cx| v.changed(window, cx));
                self.proxy
                    .update(cx, |v, cx| v.profiles_changed(window, cx));
                self.identity.update(cx, |v, cx| v.event(kind, window, cx));
            }
            "browser-record" | "vault-reveal" | "passkey" | "mail" => {
                self.identity.update(cx, |v, cx| v.event(kind, window, cx))
            }
            _ => (),
        }
    }

    /// The job list changed (progress, state).
    pub(super) fn jobs(&self, jobs: &[Job], window: &mut Window, cx: &mut App) {
        self.intruder.update(cx, |v, cx| v.jobs(jobs, window, cx));
        self.sequencer.update(cx, |v, cx| v.jobs(jobs, window, cx));
        self.discover.update(cx, |v, cx| v.jobs(jobs, window, cx));
        self.identity.update(cx, |v, cx| v.jobs(jobs, window, cx));
    }

    pub(super) fn deliver(&self, tool: Tool, handoff: Handoff, window: &mut Window, cx: &mut App) {
        match tool {
            Tool::Repeater => self
                .repeater
                .update(cx, |v, cx| v.open(handoff, window, cx)),
            Tool::Intruder => self
                .intruder
                .update(cx, |v, cx| v.open(handoff, window, cx)),
            Tool::Comparer => self.comparer.update(cx, |v, cx| v.add(handoff, window, cx)),
            Tool::Organizer => self
                .organizer
                .update(cx, |v, cx| v.add(handoff, window, cx)),
            Tool::Sequencer => self
                .sequencer
                .update(cx, |v, cx| v.add(handoff, window, cx)),
            Tool::Decoder => self.decoder.update(cx, |v, cx| v.add(handoff, window, cx)),
            _ => (),
        }
    }
}
