package main

// Scope names are from operator config, not request Host, SNI, or headers.
func l7ConfiguredScopes(c Config) (sites, tlsListeners []string) {
	if !c.L7Abuse.Enabled {
		return nil, nil
	}
	if c.L7Abuse.RequestsPerWindow > 0 || c.L7Abuse.MaxConcurrentConnections > 0 {
		for _, s := range c.Sites {
			sites = append(sites, s.Name)
		}
	}
	if c.L7Abuse.TLSHandshakePerWindow > 0 {
		for addr, tls := range publicListenerSet(c) {
			if tls && addr != "" {
				tlsListeners = append(tlsListeners, addr)
			}
		}
	}
	return
}

func validateL7ConfigScopes(c Config) error {
	sites, listeners := l7ConfiguredScopes(c)
	if err := validateL7ScopeNames(sites); err != nil {
		return err
	}
	return validateL7ScopeNames(listeners)
}
