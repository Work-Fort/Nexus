package consensus

// NodeScheduleObserver is told about a node's replicated schedule state (cordon and taints)
// after OpSetCordon or OpSetTaints applies to it, and for every node after a snapshot restore.
// It runs after the FSM lock is released, so it may read the FSM.
type NodeScheduleObserver func(nodeID string, cordoned bool, taints []string)

// SetNodeScheduleObserver registers fn as the node schedule observer (nil removes it).
func (f *ClusterFSM) SetNodeScheduleObserver(fn NodeScheduleObserver) {
	f.observerMu.Lock()
	f.nodeSchedObs = fn
	f.observerMu.Unlock()
}

func (f *ClusterFSM) notifyNodeSchedule(nodeID string, cordoned bool, taints []string) {
	f.observerMu.RLock()
	fn := f.nodeSchedObs
	f.observerMu.RUnlock()
	if fn != nil {
		fn(nodeID, cordoned, append([]string(nil), taints...))
	}
}

// notifyNodeScheduleFor reads nodeID's committed record and tells the observer about it.
func (f *ClusterFSM) notifyNodeScheduleFor(nodeID string) {
	f.observerMu.RLock()
	fn := f.nodeSchedObs
	f.observerMu.RUnlock()
	if fn == nil {
		return
	}
	rec, ok, err := f.Node(nodeID)
	if err != nil || !ok {
		return
	}
	fn(nodeID, rec.Cordoned, append([]string(nil), rec.Taints...))
}

// NodeSchedule returns nodeID's replicated cordon flag and taints; found is false when the
// node has no record.
func (f *ClusterFSM) NodeSchedule(nodeID string) (cordoned bool, taints []string, found bool) {
	rec, ok, err := f.Node(nodeID)
	if err != nil || !ok {
		return false, nil, false
	}
	return rec.Cordoned, rec.Taints, true
}

// NodeSchedule returns nodeID's replicated cordon flag and taints from the ClusterFSM; found
// is false without a ClusterFSM or a record for the node.
func (n *RaftNode) NodeSchedule(nodeID string) (cordoned bool, taints []string, found bool) {
	if n.clusterFSM == nil {
		return false, nil, false
	}
	return n.clusterFSM.NodeSchedule(nodeID)
}

// SetNodeScheduleObserver registers fn on the ClusterFSM (a no-op without one).
func (n *RaftNode) SetNodeScheduleObserver(fn func(nodeID string, cordoned bool, taints []string)) {
	if n.clusterFSM == nil {
		return
	}
	n.clusterFSM.SetNodeScheduleObserver(fn)
}
