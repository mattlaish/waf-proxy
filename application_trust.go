package main

import "errors"

// Enforced application proofs use dedicated keys. This does not establish
// application session validity or trust in any external issuer.
func validateCSRFApplicationTrust(c Config, site SiteConfig, p *csrfContractConfig) error {
	if p.Validation == nil {
		return errors.New("missing CSRF application trust")
	}
	pubs := map[string]bool{}
	for _, k := range p.Validation.Keys {
		pubs[k.PublicKey] = true
	}
	for _, other := range c.Sites {
		if other.Name != site.Name && other.CSRFContract != nil && other.CSRFContract.Validation != nil {
			for _, k := range other.CSRFContract.Validation.Keys {
				if pubs[k.PublicKey] {
					return errors.New("CSRF key reused across sites")
				}
			}
		}
		if other.CookieContract != nil && other.CookieContract.Integrity != nil {
			for _, k := range other.CookieContract.Integrity.Keys {
				if pubs[k.PublicKey] {
					return errors.New("CSRF key reused for cookie integrity")
				}
			}
		}
		if other.SignalObservation != nil && other.SignalObservation.Bot != nil {
			for _, k := range other.SignalObservation.Bot.Keys {
				if pubs[k.PublicKey] {
					return errors.New("CSRF key reused for bot observation")
				}
			}
		}
	}
	if !p.Validation.SessionContractReviewed {
		return nil
	}
	// Opt-in cross-contract check. Existing independent CSRF sites are unchanged.
	// Cookie metadata observation does not become cookie integrity enforcement.
	q := site.CookieContract
	if q == nil || q.Mode != "DETECT" || q.TargetOrigin != p.TargetOrigin {
		return errors.New("reviewed CSRF session requires same-site cookie observation contract")
	}
	for _, route := range p.Routes {
		matched := false
		for _, r := range q.Cookies {
			if r.Name == route.SessionCookie && r.Domain == "" && r.Ownership == "SERVER" && r.Purpose == "SESSION" && r.ValuePolicy == "OPAQUE" && r.Secure && r.HTTPOnly && r.Lifetime == "SESSION" && (r.SameSite == "LAX" || r.SameSite == "STRICT") && cookiePathMatches(r.Path, route.Path) {
				matched = true
			}
		}
		if !matched {
			return errors.New("CSRF route lacks matching reviewed application session cookie scope")
		}
	}
	return nil
}
