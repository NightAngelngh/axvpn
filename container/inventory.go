package main

import (
	"encoding/json"
	"strings"
)

func compositeMembers(p Profile, sourceID string) []Profile {
	plan := obj(p.Out, "config")
	if len(obj(plan, "balance")) == 0 {
		return nil
	}
	members := []Profile{}
	for _, native := range arr(plan, "outbounds") {
		raw, e := json.Marshal(M{"outbounds": []any{native}})
		if e != nil {
			continue
		}
		ps, _, e := parseProfiles(raw, sourceID)
		if e == nil && len(ps) == 1 {
			members = append(members, ps[0])
		}
	}
	return members
}

// Reconstruct membership from the stored, validated plan. No subscription fetch
// or migration is needed, and profile IDs and active engine configuration stay intact.
func sourceInventory(s Source) []Profile {
	out := append([]Profile{}, s.Profiles...)
	seen := map[string]bool{}
	for _, p := range out {
		seen[p.ID] = true
	}
	for _, p := range s.Profiles {
		for _, child := range compositeMembers(p, s.ID) {
			if !seen[child.ID] && len(out) < 1000 {
				child.Name = safeName(child.Host)
				standalone := false
				child.Standalone = &standalone
				child.StandaloneName = ""
				out = append(out, child)
				seen[child.ID] = true
			}
		}
	}
	return out
}

func independentName(p Profile, parents []string) string {
	if p.Standalone != nil {
		if !*p.Standalone {
			return ""
		}
		name := p.StandaloneName
		if name == "" {
			name = p.Name
		}
		name, _, _ = strings.Cut(name, " · proxy")
		return safeName(name)
	}
	for _, label := range append([]string{p.Name}, p.Aliases...) {
		owned := false
		for _, parent := range parents {
			if strings.HasPrefix(label, parent+" · ") {
				owned = true
				break
			}
		}
		if !owned {
			name, _, _ := strings.Cut(label, " · proxy")
			return safeName(name)
		}
	}
	return ""
}

func publicProfile(p Profile) Profile {
	p.Strategy = str(obj(obj(obj(p.Out, "config"), "balance"), "strategy"), "type")
	p.Out = nil
	p.Members = nil
	return p
}

func publicSourceProfiles(s Source, health map[string]Health) []Profile {
	inventory := sourceInventory(s)
	byID := map[string]Profile{}
	parentNames := []string{}
	childIDs := map[string]bool{}
	for _, p := range inventory {
		byID[p.ID] = p
	}
	for _, p := range s.Profiles {
		if len(obj(obj(p.Out, "config"), "balance")) > 0 {
			parentNames = append(parentNames, p.Name)
			parentNames = append(parentNames, p.Aliases...)
			for _, c := range compositeMembers(p, s.ID) {
				childIDs[c.ID] = true
			}
		}
	}
	result := []Profile{}
	for _, p := range s.Profiles {
		children := compositeMembers(p, s.ID)
		if len(children) == 0 && childIDs[p.ID] && independentName(p, parentNames) == "" {
			continue
		}
		v := publicProfile(p)
		if len(children) == 0 {
			if name := independentName(p, parentNames); name != "" {
				v.Name = name
			}
		}
		if h, ok := health[v.ID]; ok {
			v.Health = &h
		}
		for _, c := range children {
			if existing, ok := byID[c.ID]; ok {
				c = existing
			}
			name := independentName(c, parentNames)
			if name == "" {
				name = c.Host
			}
			c.Name = safeName(name)
			child := publicProfile(c)
			if h, ok := health[child.ID]; ok {
				child.Health = &h
			}
			v.Members = append(v.Members, child)
		}
		result = append(result, v)
	}
	return result
}

func findPublicProfile(ps []Profile, id string) *Profile {
	for _, p := range ps {
		if p.ID == id {
			v := p
			return &v
		}
		for _, c := range p.Members {
			if c.ID == id {
				v := c
				return &v
			}
		}
	}
	return nil
}
