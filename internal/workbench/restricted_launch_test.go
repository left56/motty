package workbench

import (
	"strings"
	"testing"
	"time"

	"motty/internal/sshconn"
)

func TestLaunchRestrictedParsesEitherSwitchInAnyOrder(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"flag before ssh2", []string{"--restricted", "/SSH2", "203.0.113.5", "/L", "ops"}},
		{"flag after ssh2", []string{"/SSH2", "203.0.113.5", "--restricted", "/L", "ops"}},
		{"slash before ssh2", []string{"/RESTRICTED", "/N", "asset", "/SSH2", "203.0.113.5"}},
		{"slash after ssh2", []string{"/SSH2", "203.0.113.5", "/P", "2200", "/restricted"}},
		{"mixed with keepalive", []string{"/SSH2", "--idle-keepalive", "1m", "203.0.113.5", "/RESTRICTED"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			text, _, link, options, err := launchText(test.args)
			if err != nil || link || !options.restricted || !strings.Contains(text, "203.0.113.5") {
				t.Fatalf("launchText(%v) = %q link %v options %+v err %v", test.args, text, link, options, err)
			}
			if strings.Contains(strings.ToLower(text), "restricted") {
				t.Fatalf("rewritten target still carries the switch: %q", text)
			}
		})
	}
}

func TestRestrictedLaunchDoesNotPersistOntoSavedHost(t *testing.T) {
	state, world, _ := launchTestState(t)
	before := len(state.hosts)
	saved := state.hosts[0]
	state.Launch([]string{"--restricted", "deploy@prod.example.com"})
	state.Wake()
	if len(world.configs) != 1 || !world.configs[0].Restricted {
		t.Fatalf("dialed %+v, want one restricted config", world.configs)
	}
	if len(state.sessions) != 1 || !state.sessions[0].host.Restricted || !state.sessions[0].host.launchRestricted || !state.sessions[0].restricted {
		t.Fatalf("session host = %+v restricted %v", state.sessions[0].host, state.sessions[0].restricted)
	}
	if state.hosts[0].Restricted || state.hosts[0].launchRestricted || state.hosts[0].CatalogID != saved.CatalogID {
		t.Fatalf("saved host changed: %+v", state.hosts[0])
	}
	if len(state.hosts) != before {
		t.Fatal("the launch wrote another host")
	}
	state.save()
	again := New(state.options)
	defer again.Close()
	if len(again.sessions) != 1 || !again.sessions[0].host.Restricted || !again.sessions[0].host.launchRestricted {
		t.Fatal("restored launch tab lost its restriction")
	}
	if again.hosts[0].Restricted || again.hosts[0].CatalogID != saved.CatalogID {
		t.Fatalf("restarted host = %+v", again.hosts[0])
	}
}

func TestRestrictedLaunchRejectsNonSSHAndDoesNotOpenIt(t *testing.T) {
	state, world, _ := launchTestState(t)
	state.Launch([]string{"--restricted", "telnet://router.example.com"})
	state.Wake()
	if len(world.configs) != 0 || len(state.sessions) != 0 {
		t.Fatalf("opened %d dials and %d sessions", len(world.configs), len(state.sessions))
	}
	if state.status != state.messages.Tools.ErrRestrictedSSH {
		t.Fatalf("status = %q", state.status)
	}
	state.status = ""
	state.Launch([]string{"/RESTRICTED", "/SSH2", "gateway.example.com", "--restricted"})
	state.Wake()
	if len(world.configs) != 1 || !world.configs[0].Restricted || world.configs[0].Host != "gateway.example.com" {
		t.Fatalf("second launch dialed %+v", world.configs)
	}
}

func TestSavedHostRestrictedRoundTripAndEditor(t *testing.T) {
	state, _, _ := launchTestState(t)
	host := state.hosts[0]
	host.Restricted = true
	state.hosts[0] = host
	state.save()
	again := New(state.options)
	defer again.Close()
	if !again.hosts[0].Restricted || again.hosts[0].launchRestricted {
		t.Fatalf("reloaded host = %+v", again.hosts[0])
	}
	again.editor.load(again.hosts[0])
	if !again.editor.restricted {
		t.Fatal("the editor dropped the saved switch")
	}
	edited := again.editor.host(again.hosts[0].ID)
	edited.CatalogID = again.hosts[0].CatalogID
	if !edited.Restricted || edited.launchRestricted || edited.CatalogID != again.hosts[0].CatalogID {
		t.Fatalf("edited host = %+v", edited)
	}
	raw := edited.transport()
	raw.Terminal = "mosh"
	var dropped Host
	if dropped.applyTransport(raw) {
		t.Fatal("a restricted mosh record was accepted")
	}
	telnet := savedTransport{Protocol: "telnet", Restricted: true}
	if !dropped.applyTransport(telnet) || dropped.Protocol != protocolTelnet || dropped.Restricted {
		t.Fatal("a non-SSH record kept restricted mode")
	}
	again.editor.terminal = terminalMosh
	again.editor.restricted = true
	if message := again.editor.validate(again.hosts, again.hosts[0].ID, again.messages); message != again.messages.Tools.ErrRestrictedSSH {
		t.Fatalf("validate = %q", message)
	}
	again.editor.restricted = false
	saved := again.editor.host(again.hosts[0].ID)
	if saved.Restricted {
		t.Fatal("turning the switch off still saved restricted mode")
	}
}

func TestLaunchRestrictedSurvivesHostEditAndReconnect(t *testing.T) {
	state, world, _ := launchTestState(t)
	state.startupReuse = true
	state.Launch([]string{"/RESTRICTED", "/SSH2", "prod.example.com", "/L", "deploy", "/P", "22"})
	state.Wake()
	if len(world.configs) != 1 || !world.configs[0].Restricted {
		t.Fatalf("first dial = %+v", world.configs)
	}
	session := &state.sessions[0]
	world.conns[0].set(func(status *sshconn.Status) { status.Phase = sshconn.PhaseFailed; status.Err = sshconn.ErrDisconnected })
	state.Wake()
	previous := state.hosts[0]
	updated := previous
	updated.Label = "Production renamed"
	state.replaceHost(0, previous, updated)
	if state.hosts[0].Restricted || state.hosts[0].launchRestricted {
		t.Fatalf("edit persisted the launch flag: %+v", state.hosts[0])
	}
	if !session.host.Restricted || !session.host.launchRestricted || session.host.Label != updated.Label {
		t.Fatalf("tab lost its launch restriction: %+v", session.host)
	}
	state.editor.load(session.host)
	if state.editor.restricted {
		t.Fatal("editing the tab's host would save the one-time flag")
	}
	state.reconnect(session)
	state.Wake()
	if len(world.configs) != 2 || !world.configs[1].Restricted {
		t.Fatalf("reconnect dialed %+v", world.configs)
	}
	if state.hosts[0].Restricted {
		t.Fatal("reconnect wrote restricted mode onto the saved host")
	}
	ordinary := state.openHostSession(state.hosts[0])
	if ordinary == nil || ordinary.ID == session.ID || ordinary.host.Restricted || ordinary.host.launchRestricted {
		t.Fatalf("ordinary reopen = %+v", ordinary)
	}
	if len(world.configs) != 3 || world.configs[2].Restricted {
		t.Fatalf("ordinary dial = %+v", world.configs[2])
	}
}

func TestRestrictedAndInteractiveOnlyStayIndependent(t *testing.T) {
	state, world, _ := launchTestState(t)
	state.Launch([]string{"--restricted", "--interactive-only", "--idle-keepalive", "1m", "deploy@prod.example.com"})
	state.Wake()
	if len(world.configs) != 1 {
		t.Fatalf("dialed %d", len(world.configs))
	}
	config := world.configs[0]
	if !config.Restricted || !config.InteractiveOnly || config.KeepAlive.Interval <= 0 || !config.KeepAlive.UseTCP {
		t.Fatalf("mixed launch config = %+v keepalive %+v", config, config.KeepAlive)
	}
	session := state.sessions[0]
	if !session.restricted || !session.interactiveOnly || session.host.IdleKeepAlive != time.Minute {
		t.Fatalf("session flags restricted %v interactive %v idle %v", session.restricted, session.interactiveOnly, session.host.IdleKeepAlive)
	}
	if state.hosts[0].Restricted || state.hosts[0].InteractiveOnly || state.hosts[0].IdleKeepAlive != 0 {
		t.Fatalf("saved host absorbed a launch option: %+v", state.hosts[0])
	}
}
