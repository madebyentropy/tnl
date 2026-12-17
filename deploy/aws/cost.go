package awsstack

import "math"

// on-demand Linux ARM prices in USD per hour. use the deployment region's
// Fargate-ARM-vCPU-Hours:perCPU, Fargate-ARM-GB-Hours and PublicIPv4:InUseAddress
// from the AWS price lists. keep unknown regions unknown.
// https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonECS/20261210175500/index.csv
// https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonVPC/20261214171413/index.csv
var hourly = map[string]struct{ cpu, memory, address float64 }{
	"af-south-1":     {0.04372, 0.0048, 0.005},
	"ap-east-1":      {0.04449, 0.00487, 0.005},
	"ap-east-2":      {0.036405, 0.003978, 0.005},
	"ap-northeast-1": {0.04045, 0.00442, 0.005},
	"ap-northeast-2": {0.03725, 0.00409, 0.005},
	"ap-northeast-3": {0.04045, 0.00442, 0.005},
	"ap-south-1":     {0.02383, 0.00261, 0.005},
	"ap-south-2":     {0.02383, 0.00261, 0.005},
	"ap-southeast-1": {0.04045, 0.00442, 0.005},
	"ap-southeast-2": {0.03885, 0.00426, 0.005},
	"ap-southeast-3": {0.04045, 0.00442, 0.005},
	"ap-southeast-4": {0.03885, 0.00426, 0.005},
	"ap-southeast-5": {0.036403, 0.003982, 0.005},
	"ap-southeast-6": {0.042735, 0.004686, 0.005},
	"ap-southeast-7": {0.036403, 0.003982, 0.005},
	"ca-central-1":   {0.03565, 0.00389, 0.005},
	"ca-west-1":      {0.03565, 0.00389, 0.005},
	"eu-central-1":   {0.03725, 0.00409, 0.005},
	"eu-central-2":   {0.04358, 0.00478, 0.005},
	"eu-north-1":     {0.0356, 0.00392, 0.005},
	"eu-south-1":     {0.03886, 0.00427, 0.005},
	"eu-south-2":     {0.037242, 0.004089, 0.005},
	"eu-west-1":      {0.03238, 0.00356, 0.005},
	"eu-west-2":      {0.03725, 0.00409, 0.005},
	"eu-west-3":      {0.03888, 0.00424, 0.005},
	"il-central-1":   {0.04145152, 0.00455168, 0.005},
	"me-central-1":   {0.04208, 0.00464, 0.005},
	"me-south-1":     {0.04208, 0.00464, 0.005},
	"mx-central-1":   {0.033999, 0.003738, 0.005},
	"sa-east-1":      {0.0557, 0.00612, 0.005},
	"sa-west-1":      {0.035618, 0.003916, 0.0055},
	"us-east-1":      {0.03238, 0.00356, 0.005},
	"us-east-2":      {0.03238, 0.00356, 0.005},
	"us-west-1":      {0.03725, 0.00409, 0.005},
	"us-west-2":      {0.03238, 0.00356, 0.005},
}

// MonthlyCost estimates the template's 256 CPU units and 512 MiB per task.
// the caller knows whether to include the optional public address.
func MonthlyCost(region string, tasks int) (compute, ipv4 float64, ok bool) {
	rate, ok := hourly[region]
	if !ok || tasks < 0 {
		return 0, 0, false
	}
	hours := 730 * float64(tasks)
	cents := func(hourly float64) float64 { return math.Round(hourly*hours*100) / 100 }
	return cents(rate.cpu/4 + rate.memory/2), cents(rate.address), true
}
