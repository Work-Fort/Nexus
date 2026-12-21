package domain

// EngineInfosForTest exposes engineInfos to the external test package.
func (p *Policy) EngineInfosForTest() []EngineInfo { return p.engineInfos() }
