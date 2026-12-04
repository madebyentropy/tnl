package installed

import "github.com/madebyentropy/tnl/internal/publisher/target"

func (j Job) TargetPlan() target.TargetPlan {
	return target.TargetPlan{Protocol: j.Protocol, Target: j.Target, Trust: j.Trust, Security: j.TargetSecurity, Project: j.Project, ProjectService: j.ProjectService}
}
