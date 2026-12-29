// Package extract contains functions to extract information from the COS event log.
package extract

import (
	"bytes"
	"fmt"

	"github.com/GoogleCloudPlatform/confidential-space/server/coscel"
	hostcel "github.com/GoogleCloudPlatform/confidential-space/server/host/coscel"
	attestpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/attestation"
	"github.com/google/go-eventlog/cel"
	"github.com/google/go-eventlog/register"
	"google.golang.org/protobuf/proto"
	pb "github.com/google/go-tpm-tools/proto/attest"
)

// Options contains the options for parsing the COS event log.
type Options struct {
	// PopulateGpuDeviceState controls whether to populate the GPU device state (default false).
	PopulateGpuDeviceState bool
	// HostPCR indicates that the event log is from a bare-metal host, rather than a VM.
	HostPCR bool
	// AllowWorkloadEvents accepts any number of WorkloadEventType events after the
	// LaunchSeparator event (default false). Their contents and count are not
	// returned, so callers that require a specific number of workload events must
	// check the event log themselves.
	AllowWorkloadEvents bool
}

// mrTypedBank is an optional interface implemented by MRBank types that specify their CEL MRType.
type mrTypedBank interface {
	register.MRBank
	MRType() cel.MRType
}

// ParseCOSCEL takes an encoded Attested COS CEL and MR bank, replays the CEL against the MRs,
// and returns the AttestedCosState.
func ParseCOSCEL(cosEventLog []byte, p register.MRBank, opts Options) (*pb.AttestedCosState, error) {
	switch b := p.(type) {
	case register.PCRBank:
		return getCOSStateFromCEL(cosEventLog, p, cel.PCRType, 0, opts)
	case register.RTMRBank:
		return getCOSStateFromCEL(cosEventLog, p, cel.CCMRType, coscel.COSCCELMRIndex, opts)
	case mrTypedBank:
		mrType := b.MRType()
		if mrType != cel.CCMRType {
			return nil, fmt.Errorf("unknown CEL MRType %d from %T", mrType, p)
		}
		return getCOSStateFromCEL(cosEventLog, p, cel.CCMRType, coscel.EventTEMSlotIndex, opts)
	default:
		return nil, fmt.Errorf("unknown register type %T", p)
	}
}

func getCOSStateFromCEL(rawCanonicalEventLog []byte, register register.MRBank, trustingRegisterType cel.MRType, expectedCCMRIndex uint8, opts Options) (*pb.AttestedCosState, error) {
	decodedCEL, err := cel.DecodeToCEL(bytes.NewBuffer(rawCanonicalEventLog))
	if err != nil {
		return nil, err
	}
	// Validate the COS event log first.
	if err := decodedCEL.Replay(register); err != nil {
		return nil, err
	}

	cosState, err := verifiedCOSState(decodedCEL, uint8(trustingRegisterType), expectedCCMRIndex, opts)
	if err != nil {
		return nil, err
	}

	return cosState, err
}

// VerifiedCOSState returns the AttestedCosState from the given event log.
func VerifiedCOSState(eventLog cel.CEL, registerType uint8, opts Options) (*pb.AttestedCosState, error) {
	return verifiedCOSState(eventLog, registerType, coscel.COSCCELMRIndex, opts)
}

func verifiedCOSState(eventLog cel.CEL, registerType uint8, expectedCCMRIndex uint8, opts Options) (*pb.AttestedCosState, error) {
	cosState := &pb.AttestedCosState{}
	cosState.Container = &pb.ContainerState{}
	cosState.HealthMonitoring = &pb.HealthMonitoringState{}
	cosState.GpuDeviceState = &pb.GpuDeviceState{}
	cosState.Container.Args = make([]string, 0)
	cosState.Container.EnvVars = make(map[string]string)
	cosState.Container.OverriddenEnvVars = make(map[string]string)

	seenSeparator := false
	seenCOSRecord := false
	for _, record := range eventLog.Records() {
		if uint8(record.IndexType) != registerType {
			return nil, fmt.Errorf("expect registerType: %d, but get %d in a CEL record", registerType, record.IndexType)
		}

		switch record.IndexType {
		case cel.PCRType:
			expectedPCR := uint8(coscel.EventPCRIndex)
			if opts.HostPCR {
				expectedPCR = hostcel.UserspacePCRIdx
			}
			if record.Index != expectedPCR {
				return nil, fmt.Errorf("found unexpected PCR %d in COS CEL log", record.Index)
			}
		case cel.CCMRType:
			if record.Index != expectedCCMRIndex {
				return nil, fmt.Errorf("found unexpected CCELMR %d in COS CEL log", record.Index)
			}
		default:
			return nil, fmt.Errorf("unknown COS CEL log index type %d", record.IndexType)
		}

		// In a host event log, there are host-specific events followed by guest workload
		// COS events. Skip leading host events, but reject any host events that
		// appear after workload COS events.
		if opts.HostPCR && hostcel.IsCOSTLV(record.Content) {
			if seenCOSRecord {
				return nil, fmt.Errorf("found host event type %d after workload COS events started in PCR %d", record.Content.Type, record.Index)
			}
			continue
		}

		// The Content.Type is not verified at this point, so we have to fail
		// if we see any events that we do not understand. This ensures that
		// we either verify the digest of event event in this PCR/RTMA, or we
		// fail to replay the event log.
		// TODO: See if we can fix this to have the Content Type be verified.
		cosTlv, err := coscel.ParseToCOSTLV(record.Content)
		if err != nil {
			return nil, err
		}
		seenCOSRecord = true

		// verify digests for the cos cel content
		if err := cel.VerifyDigests(cosTlv, record.Digests); err != nil {
			return nil, err
		}

		// After the LaunchSeparator event, only WorkloadEventType events are accepted,
		// and only when opts.AllowWorkloadEvents is set.
		if seenSeparator {
			if cosTlv.EventType == coscel.WorkloadEventType && opts.AllowWorkloadEvents {
				continue
			}
			return nil, fmt.Errorf("found COS Event Type %v after LaunchSeparator event", cosTlv.EventType)
		}

		switch cosTlv.EventType {
		case coscel.ImageRefType:
			if cosState.Container.GetImageReference() != "" {
				return nil, fmt.Errorf("found more than one ImageRef event")
			}
			cosState.Container.ImageReference = string(cosTlv.EventContent)

		case coscel.ImageDigestType:
			if cosState.Container.GetImageDigest() != "" {
				return nil, fmt.Errorf("found more than one ImageDigest event")
			}
			cosState.Container.ImageDigest = string(cosTlv.EventContent)

		case coscel.RestartPolicyType:
			restartPolicy, ok := pb.RestartPolicy_value[string(cosTlv.EventContent)]
			if !ok {
				return nil, fmt.Errorf("unknown restart policy in COS eventlog: %s", string(cosTlv.EventContent))
			}
			cosState.Container.RestartPolicy = pb.RestartPolicy(restartPolicy)

		case coscel.ImageIDType:
			if cosState.Container.GetImageId() != "" {
				return nil, fmt.Errorf("found more than one ImageId event")
			}
			cosState.Container.ImageId = string(cosTlv.EventContent)

		case coscel.EnvVarType:
			envName, envVal, err := coscel.ParseEnvVar(string(cosTlv.EventContent))
			if err != nil {
				return nil, err
			}
			cosState.Container.EnvVars[envName] = envVal

		case coscel.ArgType:
			cosState.Container.Args = append(cosState.Container.Args, string(cosTlv.EventContent))

		case coscel.OverrideArgType:
			cosState.Container.OverriddenArgs = append(cosState.Container.OverriddenArgs, string(cosTlv.EventContent))

		case coscel.OverrideEnvType:
			envName, envVal, err := coscel.ParseEnvVar(string(cosTlv.EventContent))
			if err != nil {
				return nil, err
			}
			cosState.Container.OverriddenEnvVars[envName] = envVal
		case coscel.LaunchSeparatorType:
			seenSeparator = true
		case coscel.MemoryMonitorType:
			enabled := false
			if len(cosTlv.EventContent) == 1 && cosTlv.EventContent[0] == uint8(1) {
				enabled = true
			}
			cosState.HealthMonitoring.MemoryEnabled = &enabled
		case coscel.GpuCCModeType:
			if cosState.GpuDeviceState == nil {
				cosState.GpuDeviceState = &pb.GpuDeviceState{}
			}
			ccMode, ok := pb.GPUDeviceCCMode_value[string(cosTlv.EventContent)]
			if !ok {
				return nil, fmt.Errorf("unknown GPU device CC mode in COS eventlog: %s", string(cosTlv.EventContent))
			}
			cosState.GpuDeviceState.CcMode = pb.GPUDeviceCCMode(ccMode)
		case coscel.GPUDeviceAttestationBindingType:
			if opts.PopulateGpuDeviceState {
				report := &attestpb.NvidiaAttestationReport{}
				if err := proto.Unmarshal(cosTlv.EventContent, report); err != nil {
					return nil, fmt.Errorf("failed to unmarshal GPU attestation report: %v", err)
				}
				cosState.GpuDeviceState.NvidiaAttestationReport = report
			}
		case coscel.WorkloadEventType:
			return nil, fmt.Errorf("found COS Event Type %v before LaunchSeparator event", cosTlv.EventType)

		default:
			return nil, fmt.Errorf("found unknown COS Event Type %v", cosTlv.EventType)
		}

	}
	// Return nil, nil if there are no workload COS records in the event log.
	if opts.HostPCR && !seenCOSRecord {
		return nil, nil
	}
	return cosState, nil
}
