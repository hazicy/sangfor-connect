package authchallenge

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hazicy/sangfor-connect/internal/terminal"
	"golang.org/x/term"
)

// PromptPassword reads a VPN password without terminal echo.
func PromptPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("请在终端输入密码，或设置 SCONNECT_PASSWORD")
	}
	for {
		fmt.Fprint(os.Stderr, terminal.Prompt.Text(os.Stderr, "密码（输入时不显示）："))
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		if len(b) > 0 {
			return string(b), nil
		}
		fmt.Fprintln(os.Stderr, terminal.Warning.Text(os.Stderr, "密码不能为空，请重新输入。"))
	}
}

const defaultCaptchaTimeout = 5 * time.Minute

type CLIOptions struct {
	Input          io.Reader
	Output         io.Writer
	CaptchaTimeout time.Duration
}

type CLIHandler struct {
	input          *bufio.Reader
	output         io.Writer
	captchaTimeout time.Duration
	mu             sync.Mutex
}

func NewCLIHandler(options CLIOptions) *CLIHandler {
	input := options.Input
	if input == nil {
		input = os.Stdin
	}
	output := options.Output
	if output == nil {
		output = os.Stdout
	}
	timeout := options.CaptchaTimeout
	if timeout <= 0 {
		timeout = defaultCaptchaTimeout
	}
	return &CLIHandler{
		input:          bufio.NewReader(input),
		output:         output,
		captchaTimeout: timeout,
	}
}

func (h *CLIHandler) HandleCodeChallenge(challenge CodeChallenge) (CodeResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if challenge.CanSkipSecondaryAuth {
		_, _ = fmt.Fprintln(h.output, "在验证码前加 $ 可跳过二次验证。")
	}
	input, err := h.readLine(challenge.Message)
	if err != nil {
		return CodeResponse{}, err
	}
	response := CodeResponse{Code: strings.TrimSpace(input)}
	if challenge.CanSkipSecondaryAuth {
		if code, found := strings.CutPrefix(response.Code, "$"); found {
			response.Code = strings.TrimSpace(code)
			response.SkipSecondaryAuth = true
		}
	}
	if response.Code == "" {
		return CodeResponse{}, fmt.Errorf("验证码不能为空")
	}
	return response, nil
}

func (h *CLIHandler) HandleTextCaptcha(challenge TextCaptchaChallenge) (TextCaptchaResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if challenge.OutputPath == "" {
		return TextCaptchaResponse{}, fmt.Errorf("text captcha output path is empty")
	}
	if err := os.WriteFile(challenge.OutputPath, challenge.Image, 0644); err != nil {
		return TextCaptchaResponse{}, fmt.Errorf("write captcha image: %w", err)
	}
	fmt.Fprintf(h.output, "请查看验证码图片：%s\n", challenge.OutputPath)
	code, err := h.readLine(challenge.Message)
	if err != nil {
		return TextCaptchaResponse{}, err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return TextCaptchaResponse{}, fmt.Errorf("图形验证码不能为空")
	}
	return TextCaptchaResponse{Code: code}, nil
}

func (h *CLIHandler) HandleClickCaptcha(challenge ClickCaptchaChallenge) (ClickCaptchaResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if challenge.OutputPath == "" {
		return serveCaptchaInBrowser(challenge.Image, h.captchaTimeout, h.output)
	}
	if err := os.WriteFile(challenge.OutputPath, challenge.Image, 0644); err != nil {
		return ClickCaptchaResponse{}, fmt.Errorf("write captcha image: %w", err)
	}
	fmt.Fprintf(h.output, "请查看点选验证码：%s\n", challenge.OutputPath)
	raw, err := h.readLine(challenge.Message)
	if err != nil {
		return ClickCaptchaResponse{}, err
	}
	return parseClickCaptchaResponse(raw)
}

func (h *CLIHandler) HandleExternalLogin(challenge ExternalLoginChallenge) (ExternalLoginResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if challenge.LoginURL != "" {
		_, _ = fmt.Fprintf(h.output, "请在浏览器中打开以下链接，登录后复制跳转后的完整网址：\n%s\n", challenge.LoginURL)
	}
	callback, err := h.readLine(challenge.Message)
	if err != nil {
		return ExternalLoginResponse{}, err
	}
	callback = strings.TrimSpace(callback)
	if callback == "" {
		return ExternalLoginResponse{}, fmt.Errorf("回调地址不能为空")
	}
	return ExternalLoginResponse{CallbackURL: callback}, nil
}

func (h *CLIHandler) readLine(message string) (string, error) {
	if message != "" {
		_, _ = fmt.Fprint(h.output, terminal.Prompt.Text(h.output, message))
		if !strings.HasSuffix(message, " ") && !strings.HasSuffix(message, "：") {
			_, _ = fmt.Fprint(h.output, " ")
		}
	}
	line, err := h.input.ReadString('\n')
	if err != nil && !(err == io.EOF && len(line) > 0) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func parseClickCaptchaResponse(raw string) (ClickCaptchaResponse, error) {
	var object struct {
		Coordinates [][]int `json:"coordinates"`
		Width       int     `json:"width"`
		Height      int     `json:"height"`
	}
	if json.Unmarshal([]byte(raw), &object) == nil && len(object.Coordinates) > 0 {
		response, err := pointsFromCoordinates(object.Coordinates)
		if err != nil {
			return ClickCaptchaResponse{}, err
		}
		response.Width = object.Width
		response.Height = object.Height
		return response, nil
	}

	var points []Point
	if json.Unmarshal([]byte(raw), &points) == nil && len(points) > 0 {
		return validatePoints(points)
	}

	var coordinates [][]int
	if json.Unmarshal([]byte(raw), &coordinates) == nil && len(coordinates) > 0 {
		return pointsFromCoordinates(coordinates)
	}
	return ClickCaptchaResponse{}, fmt.Errorf("请用 JSON 格式输入点击坐标，例如 [[12,34],[56,78]]")
}

func pointsFromCoordinates(coordinates [][]int) (ClickCaptchaResponse, error) {
	points := make([]Point, 0, len(coordinates))
	for _, coordinate := range coordinates {
		if len(coordinate) != 2 {
			return ClickCaptchaResponse{}, fmt.Errorf("invalid click captcha coordinate")
		}
		points = append(points, Point{X: coordinate[0], Y: coordinate[1]})
	}
	return validatePoints(points)
}

func validatePoints(points []Point) (ClickCaptchaResponse, error) {
	if len(points) == 0 {
		return ClickCaptchaResponse{}, fmt.Errorf("click captcha response is empty")
	}
	return ClickCaptchaResponse{Points: points}, nil
}
