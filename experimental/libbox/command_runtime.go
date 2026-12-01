package libbox

import (
	"context"

	"github.com/sagernet/sing-box/daemon"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *CommandServer) RuntimeCapabilities() (string, error) {
	result, err := s.StartedService.GetRuntimeCapabilities(daemon.ContextWithRuntimeActor(s.ctx, "libbox:command-owner"), &emptypb.Empty{})
	if err != nil {
		return "", err
	}
	content, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(result)
	return string(content), err
}

// RuntimeRuleSetStatus reads a batch from this command server's running
// graph. The JSON request and response use the existing RuleSetStatus proto.
func (s *CommandServer) RuntimeRuleSetStatus(requestJSON string) (string, error) {
	var request daemon.RuleSetStatusRequest
	if err := protojson.Unmarshal([]byte(requestJSON), &request); err != nil {
		return "", status.Error(codes.InvalidArgument, "invalid rule-set status request JSON")
	}
	select {
	case <-s.commandClosing:
		return "", status.Error(codes.Unavailable, "command server is closing")
	default:
	}
	ctx, cancel := context.WithTimeout(s.ctx, commandClientProbeTimeout)
	defer cancel()
	result, err := s.StartedService.GetRuleSetStatus(ctx, &request)
	if err != nil {
		return "", err
	}
	content, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(result)
	return string(content), err
}
