package routing

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"
	"k8s.io/klog/v2"

	v1core "k8s.io/api/core/v1"
)

const (
	awsThrottlingRequestDelay = 1000 * time.Millisecond
	awsMaxRetries             = 5
)

// disableSourceDestinationCheck disables src-dst check of all the VM's when cluster is provisioned on AWS. EC2 by
// default drops any packets originating or destination to a VM with IP other than that of VM's ip. This check needs to
// be disabled so that cross node pod-to-pod traffic can be sent and received by a VM.
func (nrc *NetworkRoutingController) disableSourceDestinationCheck() {
	instanceIDs := awsInstanceIDs(nrc.nodeLister.List())
	if len(instanceIDs) == 0 {
		return
	}

	// First, get the region from IMDS. This must be done before loading the full config because when using IRSA
	// (IAM Roles for Service Accounts), the STS client needs a region configured before it can assume the role to
	// get credentials.
	imdsClient := imds.New(imds.Options{})
	region, err := imdsClient.GetRegion(context.TODO(), &imds.GetRegionInput{})
	if err != nil {
		klog.Errorf("failed to get region from IMDS: %v", err)
		return
	}

	// Now load the full AWS config with the region already set
	cfg, err := config.LoadDefaultConfig(context.TODO(),
		config.WithRegion(region.Region),
		config.WithRetryMaxAttempts(awsMaxRetries))
	if err != nil {
		klog.Errorf("failed to load AWS config: %v", err)
		return
	}
	ec2Client := ec2.NewFromConfig(cfg)

	for _, instanceID := range instanceIDs {
		_, err = ec2Client.ModifyInstanceAttribute(context.TODO(),
			&ec2.ModifyInstanceAttributeInput{
				InstanceId: aws.String(instanceID),
				SourceDestCheck: &types.AttributeBooleanValue{
					Value: aws.Bool(false),
				},
			},
		)
		if err != nil {
			if apiErr, ok := errors.AsType[smithy.APIError](err); ok {
				if apiErr.ErrorCode() == "UnauthorizedOperation" {
					nrc.ec2IamAuthorized.Store(false)
					klog.Errorf("Node does not have necessary IAM creds to modify instance attribute. So skipping "+
						"disabling src-dst check. %v", apiErr.ErrorMessage())
					return

				}
			}
			klog.Errorf("failed to disable source destination check due to: %v", err)
		} else {
			klog.Infof("disabled source destination check for the instance: %s", instanceID)
		}

		// to prevent EC2 rejecting API call due to API throttling give a delay between the calls
		time.Sleep(awsThrottlingRequestDelay)
	}
}

// awsInstanceIDs returns the EC2 instance IDs of the nodes that run on AWS. Nodes on other providers, and nodes whose
// provider ID can not be parsed, are skipped without affecting the others.
func awsInstanceIDs(nodes []any) []string {
	instanceIDs := make([]string, 0, len(nodes))
	for _, obj := range nodes {
		node, ok := obj.(*v1core.Node)
		if !ok || !strings.HasPrefix(node.Spec.ProviderID, "aws") {
			continue
		}
		providerID := strings.Replace(node.Spec.ProviderID, "///", "//", 1)
		URL, err := url.Parse(providerID)
		if err != nil {
			klog.Errorf("failed to parse URL for providerID %s: %v", providerID, err)
			continue
		}
		instanceIDs = append(instanceIDs, strings.Trim(URL.Path, "/"))
	}
	return instanceIDs
}
