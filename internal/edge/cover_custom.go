// 自定义伪装页（cover_file）。

package edge

import (
	"fmt"
	"io"
	"os"
)

// maxCoverFileSize 是自定义伪装页的大小上限：页面随每个未鉴权请求发出，过大只会放大扫描流量。
const maxCoverFileSize = 1 << 20

// loadCoverFile 读取运维提供的单个 HTML 页面。内置伪装页随源码公开、各节点一模一样，换成自己的页面才认不出来。
func loadCoverFile(path string) ([]byte, error) {
	// 先 Stat 再打开：打开一个没有写端的管道会永远阻塞，节点启动、check、config set 都会卡住。
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxCoverFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || len(b) > maxCoverFileSize {
		return nil, fmt.Errorf("%s must be 1..%d bytes", path, maxCoverFileSize)
	}
	return b, nil
}

// customCover 报告是否在用自定义页面。
func (c *ServerConfig) customCover() bool { return c != nil && len(c.coverPage) > 0 }

// coverBody 返回伪装页正文：自定义页面优先，否则是内置页面（站点名按 cover_name）。
func (c *ServerConfig) coverBody() []byte {
	if c == nil {
		return renderCover("")
	}
	if c.customCover() {
		return c.coverPage
	}
	return renderCover(c.CoverName)
}
