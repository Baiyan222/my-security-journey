/* ==========================================================================
   网络安全漏洞学习手册 · 内容数据
   --------------------------------------------------------------------------
   仅用于授权教学。所有域名、账号、案例与数据均为虚构，演示内容均为模拟。
   不包含真实目标地址、真实凭据或可执行的攻击工具。
   数据结构：4 层 → 8 类 → 23 个漏洞
   ========================================================================== */
(function () {
  "use strict";

  /** 把多行文本整理成字符串，便于维护演示终端与请求/响应内容。 */
  const lines = (...items) => items.join("\n");

  const vulnerabilityBank = {
    "sql-injection": {
      id: "sql-injection",
      name: "SQL 注入",
      en: "SQL Injection",
      layer: "application",
      category: "injection",
      severity: "high",
      summary: "当用户输入被直接拼进 SQL 语句，输入就能改变查询结构；参数化查询把“数据”和“代码”彻底分开。",
      keywords: ["数据库", "登录", "查询", "参数化查询", "拼接", "SQL", "注入"],
      principle: `登录、搜索、筛选等功能最终都要把用户输入交给数据库。若程序用字符串拼接生成 SQL，输入中的引号或逻辑表达式就会被数据库当成语句的一部分，原本的查询条件可能被改写。

关键不在于“过滤掉哪些字符”，而在于边界：SQL 语句的结构必须预先固定，用户输入只能作为绑定参数参与比较。`,
      attackSteps: [
        "识别输入点：登录框、搜索框、筛选条件和排序参数，哪些值会进入数据库查询。",
        "在授权的本地靶场中，用单引号等特殊字符观察响应是否异常，判断输入有没有改变查询结构。",
        "比较正常请求与异常请求的返回差异，确认服务端是否在拼接 SQL。",
        "在靶场验证能否读到本不该展示的模拟记录，达到证明目的后立即停止并保存证据。",
        "把复现步骤、影响与修复建议交给开发团队，修复后用同样的用例复测。"
      ],
      caseStudies: [
        {
          title: "「青柠校园」图书检索异常（虚构）",
          scene: "一名学生在授权靶场的搜索框输入单引号，页面返回数据库报错；继续验证后发现登录查询也能被改写，而且演示数据库账号拥有整库读取权限。",
          lesson: "错误回显只是线索，不是修复手段。参数化查询和最小权限数据库账号必须同时到位。"
        },
        {
          title: "排序参数里的隐藏拼接（虚构）",
          scene: "开发给用户 ID 使用了参数绑定，却把 sort=price 直接拼进 ORDER BY。安全评审时，一个不在白名单里的排序字段暴露了这条遗漏的查询路径。",
          lesson: "表名、列名和排序方向往往无法用普通占位符绑定，应使用固定白名单映射，而不是拼接。"
        }
      ],
      impact: "攻击者可能读取、篡改或删除数据，绕过登录，甚至借助高权限数据库账号影响整库。即使只能读取，也会造成隐私泄露、业务欺诈与合规风险。",
      defenses: [
        "所有用户输入都使用参数化查询或预编译语句，不把值拼进 SQL。",
        "无法参数化的部分（表名、列名、排序方向）使用固定白名单映射。",
        "应用连接数据库时使用最小权限账号，只授予当前业务需要的库表操作。",
        "生产环境关闭详细 SQL 报错，返回统一错误页，同时把细节写入内部日志。",
        "对登录、查询等关键接口做输入校验、速率限制与异常行为监控。",
        "把 SQL 注入用例纳入代码评审、自动化扫描和上线前安全测试。"
      ],
      demo: {
        title: "从普通登录到参数化查询",
        steps: [
          {
            title: "正常登录：输入只是值",
            scene: "浏览器 · 登录页",
            terminal: lines(
              "$ POST /login",
              "> username = lin",
              "> password = demo-pass",
              "▶ 生成查询：username = 'lin' AND password = 'demo-pass'",
              "✓ 200 OK · 匹配 1 条用户记录"
            ),
            request: lines("POST /login", `{"username":"lin","password":"demo-pass"}`),
            response: lines("200 OK", `{"ok":true,"user":{"id":101,"name":"林晓"}}`),
            highlight: "正常输入只改变条件里的“值”，SQL 语句结构保持不变。",
            caption: "小林在演示站点输入自己的账号密码，服务端按预期查到一条记录。",
            risk: "此时没有注入，风险点在于服务端将如何生成这条查询。"
          },
          {
            title: "输入触发：引号改变语句结构",
            scene: "浏览器 · 登录页",
            terminal: lines(
              "$ 收到登录表单",
              "> username = ' OR '1'='1",
              "> password = demo-pass",
              "▶ 单引号试图提前闭合字符串",
              "! 现在还不能确定是否会执行，取决于服务端如何拼接"
            ),
            request: lines("POST /login", "username=' OR '1'='1", "password=demo-pass"),
            response: "等待服务端处理…",
            highlight: "单引号尝试闭合字符串，OR '1'='1 让 WHERE 条件趋向恒真。",
            caption: "在本地靶场里，测试者输入了带单引号和逻辑表达式的用户名。",
            risk: "如果输入被直接拼接，这就不再是用户名，而是 SQL 结构的一部分。"
          },
          {
            title: "服务端变化：输入被拼进 SQL",
            scene: "终端 · 登录服务",
            terminal: lines(
              "$ 教学代码（错误示例）：",
              `query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"`,
              "▶ SELECT * FROM users WHERE username = '' OR '1'='1' AND password = 'demo-pass'",
              "! 数据库收到的查询结构已被改写"
            ),
            request: lines("username = ' OR '1'='1", "password = demo-pass"),
            response: "查询执行中…",
            highlight: "字符串拼接让用户输入混入 SQL 语法，WHERE 条件被重新解释。",
            caption: "服务端把输入原样拼进查询，数据库看到的是一个被改写过的条件。",
            risk: "这就是 SQL 注入的根因：数据与 SQL 代码之间没有边界。"
          },
          {
            title: "结果：返回所有用户",
            scene: "终端 · 数据库响应",
            terminal: lines(
              "$ 查询返回",
              "▶ 4 行用户记录（模拟数据）",
              "! 本应只返回 1 条",
              "! 密码条件没有按预期生效"
            ),
            request: lines("username = ' OR '1'='1", "password = demo-pass"),
            response: lines(
              "200 OK",
              `{"ok":true,"users":["admin_demo","lin","chen","guest_demo"]}`
            ),
            highlight: "条件恒真后，数据库返回了演示表中的全部用户。",
            caption: "登录页面直接跳进了首个演示账号，其余账号也被响应带出。",
            risk: "真实系统中，这可能意味着账号接管、数据泄露，甚至写入或删除数据。"
          },
          {
            title: "防御对比：参数化查询",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的查询",
              "▶ SELECT id, name FROM users WHERE username = ? AND password_hash = ?",
              `> 绑定参数：["' OR '1'='1", "<demo-pass 的哈希>"]`,
              "✓ 输入只作为字符串比较，匹配 0 条",
              "✓ 返回统一的 401 错误"
            ),
            request: lines("username = ' OR '1'='1", "password = demo-pass"),
            response: lines("401 Unauthorized", `{"ok":false,"message":"用户名或密码错误"}`),
            highlight: "参数化查询把 SQL 结构和数据分开，输入无法改变查询逻辑。",
            caption: "修复后，同样的输入只被当成一个普通用户名，登录被安全拒绝。",
            risk: "防御生效：参数化查询 + 统一错误提示 + 最小权限数据库账号。"
          }
        ]
      }
    },

    "xss": {
      id: "xss",
      name: "跨站脚本（XSS）",
      en: "Cross-Site Scripting (XSS)",
      layer: "application",
      category: "injection",
      severity: "high",
      summary: "当不可信内容被浏览器当成 HTML 或脚本执行，攻击者就能以访客身份读取页面数据、冒充用户操作。",
      keywords: ["XSS", "跨站脚本", "脚本", "存储型", "反射型", "DOM", "输出编码", "CSP"],
      principle: `页面会把评论、昵称、搜索词等内容重新展示给用户。如果服务端或前端把这些内容直接放进 HTML，而没有根据输出位置做编码，浏览器就会把其中的标签和事件当成页面代码执行。

XSS 常见三类：反射型把输入立即回显，存储型把恶意内容保存后展示给其他访客，DOM 型则由前端脚本把不可信数据写入危险的 DOM 位置。防御的核心是“按输出上下文编码”，而不是只删除几个标签。`,
      attackSteps: [
        "找到会展示用户内容的页面：评论、昵称、个人简介、搜索结果等。",
        "在授权靶场提交包含 HTML 标签的测试文本，观察它被转义、被过滤，还是被当成页面代码执行。",
        "分别检查 HTML 正文、属性、URL 和脚本上下文，确认输出编码是否与位置匹配。",
        "若标签被执行，停止扩大影响，只用授权测试账号和虚构内容保存证据。",
        "提交报告并复测：输出编码、富文本白名单清洗与 CSP 是否同时到位。"
      ],
      caseStudies: [
        {
          title: "「星野笔记」评论区的弹窗（虚构）",
          scene: "一条包含模拟脚本标签的评论被原样保存并展示，所有打开笔记的访客都会看到同一个弹窗。测试只使用了 alert('demo')，没有读取任何真实数据。",
          lesson: "存储型 XSS 影响的是后续访客。保存时若不做处理，输出时又直接拼进 HTML，就会把风险扩散给所有人。"
        },
        {
          title: "个人简介里的加粗标签（虚构）",
          scene: "昵称在 HTML 正文里被正确转义，但个人主页把同一份数据放进了 HTML 属性。一个带引号的测试文本让属性被提前闭合，页面结构发生变化。",
          lesson: "同一个值在不同上下文需要不同编码。只修一个输出点，并不能保护整个页面。"
        }
      ],
      impact: "攻击者可以读取页面可访问的数据、冒充用户发起操作，或把访客引向伪造页面。存储型 XSS 还可能在大规模用户访问时持续生效，损害品牌信任。",
      defenses: [
        "按输出上下文（HTML 正文、属性、URL、JavaScript、CSS）做转义，优先使用模板引擎的自动转义。",
        "避免把不可信数据交给 innerHTML、outerHTML、document.write 等危险接口。",
        "富文本内容使用成熟的白名单清洗器，只允许必要的标签和属性。",
        "部署内容安全策略（CSP），减少内联脚本与未知来源脚本的执行空间。",
        "为会话 Cookie 设置 HttpOnly、Secure 与 SameSite，降低脚本读取会话的风险。",
        "对用户内容做安全测试，覆盖存储、反射与 DOM 三类场景。"
      ],
      demo: {
        title: "一条评论如何变成访客页面里的脚本",
        steps: [
          {
            title: "正常评论：文本被安全显示",
            scene: "浏览器 · 评论列表",
            terminal: lines(
              "$ POST /notes/101/comments",
              `> content: "这篇文章很有帮助"`,
              "▶ 页面把评论作为纯文本输出",
              "✓ 201 Created · 评论已显示"
            ),
            request: lines("POST /notes/101/comments", `{"content":"这篇文章很有帮助"}`),
            response: lines("201 Created", `{"id":"c_2048","content":"这篇文章很有帮助"}`),
            highlight: "正常文本只会成为一个字符串节点，不会变成可执行内容。",
            caption: "访客在笔记页面看到一条普通评论，浏览器只把它当作文字。",
            risk: "此时没有风险，关键看服务端是否区分“文本”和“HTML 结构”。"
          },
          {
            title: "输入触发：评论里夹带模拟标签",
            scene: "浏览器 · 评论表单",
            terminal: lines(
              "$ 评论输入（模拟）",
              `> content = 你好 <script>alert('demo')</script>`,
              "▶ 表单原样提交到服务端",
              "! 浏览器尚未执行，危险取决于之后如何输出"
            ),
            request: lines("POST /notes/101/comments", `{"content":"你好 <script>alert('demo')</script>"}`),
            response: "正在提交…",
            highlight: "输入中的标签被当作普通字符串发送，尚未在页面上执行。",
            caption: "测试者提交了包含模拟脚本标签的评论，演示只用于观察输出行为。",
            risk: "如果保存后又被按 HTML 渲染，这个标签就会从文本变成代码。"
          },
          {
            title: "服务端变化：原文保存，原样渲染",
            scene: "终端 · 评论服务",
            terminal: lines(
              "$ 评论写入数据库",
              "▶ content = 你好 <script>alert('demo')</script>",
              "! 保存时没有做编码或清洗",
              "> 读取接口按 HTML 片段返回内容"
            ),
            request: lines("POST /notes/101/comments", `{"content":"你好 <script>alert('demo')</script>"}`),
            response: lines(
              "201 Created",
              `{"id":"c_2049","content":"你好 <script>alert('demo')</script>"}`
            ),
            highlight: "危险内容被原样存储，并将在之后被其他访客的浏览器解析。",
            caption: "服务端把评论原样保存，随后又把这段内容作为页面 HTML 的一部分返回。",
            risk: "存储型 XSS 的风险会随着页面被访问而持续存在。"
          },
          {
            title: "结果：访客页面执行脚本",
            scene: "浏览器 · 访客页面",
            terminal: lines(
              "$ 访客打开 /notes/101",
              "> 页面 HTML 中出现评论内容",
              "▶ 浏览器把 <script> 当作可执行代码",
              "! 页面弹出 alert('demo')（模拟演示）"
            ),
            request: lines("GET /notes/101", "Cookie: session=demo-session"),
            response: lines("200 OK", "页面渲染完成", "模拟弹窗：alert('demo')"),
            highlight: "脚本以访客的身份在页面上下文中执行。",
            caption: "当另一位访客打开笔记，浏览器执行了评论里的标签，页面弹出模拟提示。",
            risk: "在真实场景中，脚本可能读取页面数据、代替用户操作，或把访客引向伪造页面。"
          },
          {
            title: "防御对比：输出编码 + CSP",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 输出时进行 HTML 编码",
              "▶ &lt;script&gt;alert('demo')&lt;/script&gt;",
              "> 浏览器把它显示成普通文字",
              "✓ CSP 禁止内联脚本（演示策略）",
              "✓ 未出现模拟弹窗"
            ),
            request: lines("GET /notes/101", "Cookie: session=demo-session"),
            response: lines(
              "200 OK",
              "你好 &lt;script&gt;alert('demo')&lt;/script&gt;",
              "模拟弹窗：未出现"
            ),
            highlight: "输出时转义让标签失去执行能力，CSP 提供额外一层兜底。",
            caption: "修复后，评论以文字形式显示，访客页面保持安全。",
            risk: "防御生效：上下文输出编码 + 富文本白名单 + CSP + HttpOnly 会话 Cookie。"
          }
        ]
      }
    },

    "command-injection": {
      id: "command-injection",
      name: "命令注入",
      en: "Command Injection",
      layer: "application",
      category: "injection",
      severity: "high",
      summary: "当应用把用户输入拼进操作系统命令，输入中的命令分隔符就能改变命令边界，让服务端执行额外操作。",
      keywords: ["命令注入", "操作系统", "shell", "诊断", "参数数组", "白名单", "命令分隔符"],
      principle: `有些功能需要调用操作系统命令，例如网络诊断、文件转换或媒体处理。如果代码把用户输入直接拼进 shell 命令行，分号、管道符或逻辑运算符就会被 shell 解释成新的指令边界。

即使不经过 shell，把输入放进错误的参数位置也可能改变程序行为。更稳妥的做法是：不把不可信输入交给 shell，优先使用语言内置 API 或参数数组，并对输入做严格白名单校验。`,
      attackSteps: [
        "观察哪些功能会运行操作系统命令：网络诊断、文件转换、批量处理等。",
        "在本地靶场提交正常输入，记录预期输出和耗时作为基线。",
        "用包含命令分隔符的无害标记测试命令边界是否被改变，只观察是否出现额外输出。",
        "确认现象后立即停止，不读取文件、不建立网络连接，只保留演示证据。",
        "推动修复：移除 shell 调用、改用参数数组、校验输入并降低进程权限。"
      ],
      caseStudies: [
        {
          title: "「云杉运维台」的 ping 工具（虚构）",
          scene: "运维台的网络诊断页把主机名直接拼进系统命令。测试人员在授权环境中输入了带分号的示例主机名，返回结果里出现了额外的标记文本。",
          lesson: "只要输入能改变 shell 的命令边界，诊断工具也会变成执行入口。"
        },
        {
          title: "文件转换器中的文件名（虚构）",
          scene: "一个内部文件转换服务把上传文件名传给外部命令。文件名里的特殊字符让转换失败并产生了意料之外的输出，评审发现命令参数没有做任何校验。",
          lesson: "文件名、标题等看似普通的字段，只要进入命令行就必须按不可信输入处理。"
        }
      ],
      impact: "攻击者可能以服务进程的权限执行操作系统命令，读取或修改文件、安装后门，或把服务器当作跳板。容器、低权限账号和只读文件系统能限制影响，但不能替代码修复缺陷。",
      defenses: [
        "不要把用户输入拼进 shell 命令，优先使用语言内置 API。",
        "必须启动子进程时使用参数数组并禁用 shell，避免字符串命令。",
        "只允许通过严格白名单的字符与格式，例如限定主机名、文件类型和长度。",
        "让执行外部命令的进程使用最低权限账号，并限制它可以访问的目录与网络。",
        "设置命令超时，捕获并记录异常，避免把原始命令输出直接返回给用户。",
        "在生产环境关闭不必要的诊断功能，并对其做身份认证与访问审计。"
      ],
      demo: {
        title: "诊断工具里的分号与命令边界",
        steps: [
          {
            title: "正常诊断：主机名只是参数",
            scene: "浏览器 · 诊断工具",
            terminal: lines(
              "$ POST /diagnose",
              "> host = shop.example",
              "▶ 服务端准备执行：ping -c 1 shop.example",
              "✓ 1 packets transmitted, 1 received（模拟）"
            ),
            request: lines("POST /diagnose", `{"host":"shop.example"}`),
            response: lines("200 OK", "PING shop.example", "1 packets transmitted, 1 received（模拟）"),
            highlight: "主机名被当作 ping 的一个参数，命令结构保持正常。",
            caption: "运维人员在演示诊断页输入了一个普通主机名，服务返回正常结果。",
            risk: "此时没有额外命令，风险取决于服务端如何构造命令行。"
          },
          {
            title: "输入触发：输入里出现命令分隔符",
            scene: "浏览器 · 诊断工具",
            terminal: lines(
              "$ 收到诊断请求",
              "> host = shop.example; echo DEMO",
              "▶ 分号在 shell 中表示前一条命令结束、后一条命令开始",
              "! 输入尚未执行，接下来看服务端如何拼接"
            ),
            request: lines("POST /diagnose", `{"host":"shop.example; echo DEMO"}`),
            response: "等待服务端处理…",
            highlight: "分号把输入切成了两段，第二段可能被 shell 当成独立命令。",
            caption: "测试者在本地靶场的主机名输入框里加入分号和一个无害标记。",
            risk: "如果输入被直接拼进 shell，命令边界就不再由程序控制。"
          },
          {
            title: "服务端变化：输入被拼进 shell 命令",
            scene: "终端 · 诊断服务",
            terminal: lines(
              "$ 教学代码（错误示例）：",
              `command = "ping -c 1 " + host`,
              "▶ shell 收到：ping -c 1 shop.example; echo DEMO",
              "! 分号后的内容变成第二条命令",
              "! shell = true 时，元字符会被解释"
            ),
            request: lines("host = shop.example; echo DEMO"),
            response: "命令执行中…",
            highlight: "字符串拼接让 shell 把输入中的分隔符当成了命令结构。",
            caption: "服务端把主机名直接拼进命令字符串，shell 接收到了两段内容。",
            risk: "命令注入的根因不是某个特殊字符，而是把数据交给了 shell 解析。"
          },
          {
            title: "结果：额外命令被执行",
            scene: "终端 · 诊断服务",
            terminal: lines(
              "$ 命令返回",
              "> ping 输出……",
              "▶ DEMO",
              "! 输入成功改变了命令边界（模拟）"
            ),
            request: lines("host = shop.example; echo DEMO"),
            response: lines("200 OK", "PING shop.example …（模拟）", "DEMO"),
            highlight: "响应里多出的标记表明：shell 执行了输入拼接出来的第二段命令。",
            caption: "诊断结果里出现了输入中的标记，说明服务端执行了额外的命令。",
            risk: "在真实系统中，这可能意味着以服务权限读取文件、修改内容或继续横向移动。"
          },
          {
            title: "防御对比：白名单 + 参数数组",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的诊断服务",
              "▶ 校验 host 是否符合主机名格式",
              "✗ 输入包含分号，直接返回 400",
              "> 即使需要执行命令，也使用参数数组并禁用 shell"
            ),
            request: lines("POST /diagnose", `{"host":"shop.example; echo DEMO"}`),
            response: lines("400 Bad Request", `{"ok":false,"message":"主机名格式不合法"}`),
            highlight: "非法字符在进入命令之前就被拒绝，命令执行接口也不再接受 shell 字符串。",
            caption: "修复后，带分隔符的输入被直接拒绝，诊断功能只接受合法主机名。",
            risk: "防御生效：不经过 shell、严格白名单、最低权限运行，并记录异常请求。"
          }
        ]
      }
    },

    "broken-access-control": {
      id: "broken-access-control",
      name: "越权",
      en: "Broken Access Control",
      layer: "application",
      category: "access-control",
      severity: "high",
      summary: "系统确认了“你是谁”，却没有确认“你能碰哪个资源”；只要改一个编号，就可能看到别人的数据。",
      keywords: ["越权", "访问控制", "IDOR", "水平越权", "垂直越权", "对象归属", "权限"],
      principle: `身份验证回答“你是谁”，访问控制回答“你能做什么”。很多接口只检查用户已经登录，却直接把客户端传来的对象 ID 或角色字段用于查询和操作。

水平越权是同一角色的用户访问彼此的资源，例如用自己的登录态打开别人的订单；垂直越权是低权限用户访问管理员功能。更隐蔽的情况包括：只在前端隐藏按钮、信任客户端传入的 role 字段、批量接口漏掉某一个对象的归属校验。权限判断必须在服务端、在每一次访问时完成。`,
      attackSteps: [
        "在授权环境中用两个测试账号准备各自的数据，例如账号 A 与账号 B 的演示订单。",
        "观察请求中用于定位资源的对象标识，比较自己两个账号的资源编号形式。",
        "只在自己的测试数据范围内替换标识，确认服务端是否返回不属于当前账号的对象。",
        "记录最小证据后立即停止，不访问或修改真实用户的数据。",
        "修复后复测：服务端是否按当前会话身份校验对象归属与角色权限。"
      ],
      caseStudies: [
        {
          title: "「拾光商城」订单详情（虚构）",
          scene: "测试账号 A 在订单详情页把自己的订单编号改成相邻编号，响应返回了账号 B 的收货信息。接口只检查了“是否登录”，没有检查订单属于谁。",
          lesson: "对象 ID 不可预测并不等于授权。服务端必须在每次读取时比较资源归属与当前身份。"
        },
        {
          title: "管理接口只在前端隐藏（虚构）",
          scene: "普通用户的菜单里看不到“导出用户”按钮，但页面的 JavaScript 里保留了接口地址。测试账号直接请求该接口，接口只验证了登录状态，没有验证管理员角色。",
          lesson: "前端隐藏是体验设计，不是访问控制。授权必须由服务端完成。"
        }
      ],
      impact: "越权可能导致隐私数据泄露、他人订单被读取或修改、普通用户获得管理员能力。批量接口一旦遗漏校验，影响面会在一次请求中扩大。",
      defenses: [
        "每个请求都在服务端重新判断权限，不依赖前端隐藏或客户端传来的角色字段。",
        "使用当前会话中的用户身份查询资源，并在返回前校验对象归属。",
        "采用默认拒绝策略，新接口默认需要明确授权后才能放行。",
        "对管理功能做角色校验，并对高风险操作增加二次确认或审批。",
        "用多账号自动化测试覆盖对象级与功能级权限，特别是批量接口。",
        "记录敏感访问日志，对短时间内的越权尝试发出告警。"
      ],
      demo: {
        title: "只改了一个订单编号，为什么就看到了别人的数据",
        steps: [
          {
            title: "账号 A 正常打开自己的订单",
            scene: "浏览器 · 订单详情",
            terminal: lines(
              "$ 会话：user_A（已登录）",
              "> GET /api/orders/ORD-1001",
              "▶ 服务端按 ID 读取订单",
              "✓ 返回 user_A 的订单"
            ),
            request: "GET /api/orders/ORD-1001",
            response: lines("200 OK", `{"order":"ORD-1001","owner":"user_A","total":"128 演示积分"}`),
            highlight: "当前会话属于 user_A，订单 ORD-1001 也属于 user_A。",
            caption: "账号 A 打开自己的演示订单，接口返回了正确的数据。",
            risk: "此时授权关系一致，接下来观察服务端是否会检查对象归属。"
          },
          {
            title: "修改 URL 中的对象标识",
            scene: "浏览器 · 订单详情",
            terminal: lines(
              "$ 会话：user_A（已登录）",
              "> GET /api/orders/ORD-1002",
              "▶ 只改动了客户端可见的订单编号",
              "> 等待服务端响应"
            ),
            request: "GET /api/orders/ORD-1002",
            response: "等待响应…",
            highlight: "请求里的对象编号变成了 ORD-1002，但登录会话仍然是 user_A。",
            caption: "测试者在浏览器地址里把订单编号改成了相邻的 ORD-1002。",
            risk: "如果服务端只检查登录状态，它并不知道这个对象不属于当前用户。"
          },
          {
            title: "服务端变化：只检查登录，不检查归属",
            scene: "终端 · 订单服务",
            terminal: lines(
              "$ 鉴权日志",
              "> 已登录：user_A ✓",
              "> 对象归属校验：未执行",
              "▶ 按 ORD-1002 直接查询数据库",
              "! 缺少“这个订单属于谁”的判断"
            ),
            request: "GET /api/orders/ORD-1002",
            response: "查询中…",
            highlight: "服务端确认了会话有效，却没有比较订单归属。",
            caption: "订单服务只验证了登录状态，直接按编号读取了订单。",
            risk: "这是典型的对象级授权缺失：控制器做了认证，却漏掉了授权。"
          },
          {
            title: "结果：返回账号 B 的订单",
            scene: "浏览器 · 订单详情",
            terminal: lines(
              "$ 响应",
              "▶ 200 OK · owner = user_B",
              "! user_A 看到了 user_B 的收货信息（模拟数据）",
              "> 页面正常渲染，没有任何异常提示"
            ),
            request: "GET /api/orders/ORD-1002",
            response: lines(
              "200 OK",
              `{"order":"ORD-1002","owner":"user_B","phone":"138****0002","address":"演示地址 B"}`
            ),
            highlight: "订单数据属于 user_B，却被返回给了 user_A 的会话。",
            caption: "账号 A 的页面上出现了账号 B 的演示订单，越权读取成功。",
            risk: "真实系统中，泄露的可能是收货地址、支付信息或其他用户隐私。"
          },
          {
            title: "防御对比：对象归属校验",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的鉴权流程",
              "> 已登录：user_A ✓",
              "▶ 读取订单 ORD-1002，比较 owner 与当前用户",
              "✓ user_A ≠ user_B",
              "✓ 返回 403 Forbidden"
            ),
            request: "GET /api/orders/ORD-1002",
            response: lines("403 Forbidden", `{"ok":false,"message":"无权访问该订单"}`),
            highlight: "服务端先取到订单，再比较归属；不一致就拒绝，而不是返回数据。",
            caption: "同样改编号，修复后的接口返回 403，账号 A 只能看到自己的订单。",
            risk: "防御生效：服务端对象级授权 + 默认拒绝 + 越权测试。"
          }
        ]
      }
    },

    "csrf": {
      id: "csrf",
      name: "跨站请求伪造",
      en: "Cross-Site Request Forgery (CSRF)",
      layer: "application",
      category: "access-control",
      severity: "medium",
      summary: "用户已经登录了 A 站点，却在访问 B 站点时被诱导发出请求；浏览器自动带上的 Cookie，让 A 站点误以为这是用户本人的操作。",
      keywords: ["CSRF", "跨站请求伪造", "Cookie", "SameSite", "Token", "状态变更", "来源校验"],
      principle: `很多站点靠 Cookie 识别登录状态，而浏览器会在请求目标站点时自动携带对应的 Cookie。攻击者不需要知道用户的密码，只要让用户浏览器向已登录的站点发出一个状态变更请求，就可能以用户身份完成操作。

CSRF 的发生通常同时满足三个条件：用户已登录目标站点、敏感操作只依赖自动携带的凭据、服务端没有校验请求是否来自自己的页面。防御要从浏览器策略和服务端校验两端同时入手。`,
      attackSteps: [
        "观察目标站点的敏感操作是否只依赖自动携带的登录 Cookie，例如修改资料、发起转账。",
        "在授权靶场准备两个独立域名：受保护的演示站点与模拟第三方页面。",
        "让已登录的测试用户在第三方页面触发一次无令牌的模拟操作，观察服务端是否接受。",
        "每次只验证一个最小操作，不造成真实资金、数据或配置变更。",
        "验证修复：SameSite Cookie、CSRF Token、来源校验与关键操作的二次确认。"
      ],
      caseStudies: [
        {
          title: "「晴空银行」模拟转账页（虚构）",
          scene: "测试用户在授权演示银行保持登录，随后打开了另一个教学页面。该页面加载后自动向银行提交了一张隐藏的转账表单。由于请求带有有效 Cookie 且没有 CSRF Token，银行接受了操作。",
          lesson: "只要敏感操作只认 Cookie、不校验请求来源，第三方页面就可能代替用户发起请求。"
        },
        {
          title: "删除账号的 GET 链接（虚构）",
          scene: "一个演示站点把“删除账号”做成了 GET 链接。测试者把链接放进一张图片地址里，用户浏览页面时便触发了删除请求。",
          lesson: "状态变更不应该使用 GET。可被图片或链接触发的请求，风险远高于需要显式表单提交的操作。"
        }
      ],
      impact: "用户可能在不知情的情况下修改资料、发起交易、授权第三方或删除数据。若受害者是管理员，影响范围会进一步扩大。这类攻击不依赖窃取密码，因此容易被低估。",
      defenses: [
        "为会话 Cookie 设置 SameSite=Lax 或 Strict，减少跨站自动携带。",
        "对状态变更请求校验不可预测的 CSRF Token，并确保令牌绑定用户会话。",
        "校验 Origin 与 Referer，拒绝来源异常的跨站请求。",
        "所有修改操作使用 POST、PUT、PATCH、DELETE，不使用 GET 执行状态变更。",
        "对转账、改密码、授权等高风险操作要求重新输入密码或通过 MFA 确认。",
        "为 JSON API 使用合适的自定义请求头与严格的 CORS 策略，避免宽泛放行。"
      ],
      demo: {
        title: "浏览器自动携带的 Cookie，如何替用户做了决定",
        steps: [
          {
            title: "用户在演示银行登录",
            scene: "浏览器 · 演示银行",
            terminal: lines(
              "$ POST /login",
              "> 登录成功",
              "▶ 浏览器保存会话 Cookie：sid=demo-session",
              "> 用户保持登录状态"
            ),
            request: lines("POST /login", `{"user":"student_demo","password":"••••••"}`),
            response: lines("200 OK", "Set-Cookie: sid=demo-session; HttpOnly; SameSite=Lax"),
            highlight: "登录成功后，浏览器会保存银行站点的会话 Cookie。",
            caption: "用户在演示银行登录，浏览器记住了他的会话。",
            risk: "Cookie 将在之后访问该银行站点时被自动携带，这既是便利，也是风险前提。"
          },
          {
            title: "访问第三方页面，触发隐藏请求",
            scene: "浏览器 · 第三方页面",
            terminal: lines(
              "$ GET /gift/demo.html",
              "▶ 页面加载后自动提交一张隐藏表单",
              "> 目标：https://bank.example/transfer",
              "> 浏览器按规则自动带上 bank.example 的 Cookie"
            ),
            request: lines("GET /gift/demo.html", "Host: third-party.example"),
            response: lines("200 OK", "模拟页面：自动提交表单"),
            highlight: "第三方页面不需要读取银行 Cookie，它只需要让浏览器发出请求。",
            caption: "用户在同一个浏览器里打开了另一个教学页面，页面自动提交了一张指向银行的表单。",
            risk: "只要请求能触发，且银行端没有额外校验，用户就可能“被操作”。"
          },
          {
            title: "网络变化：浏览器自动附带凭据",
            scene: "网络 · 请求链路",
            terminal: lines(
              "$ 浏览器发出跨站 POST",
              "▶ POST https://bank.example/transfer",
              "> Cookie: sid=demo-session（自动携带）",
              "! 请求来自第三方页面，但服务端看到的是有效会话"
            ),
            request: lines("POST /transfer", "Cookie: sid=demo-session", "to=DEMO-ACCOUNT&points=10"),
            response: "等待处理…",
            highlight: "这是 CSRF 的关键条件：浏览器会自动携带目标站点的 Cookie。",
            caption: "浏览器按照 Cookie 规则，把银行的会话凭据一起发给了银行。",
            risk: "服务端看到的是“一个已经登录的用户”，很难从 Cookie 本身判断页面来源。"
          },
          {
            title: "结果：银行按有效会话处理",
            scene: "终端 · 银行服务",
            terminal: lines(
              "$ 请求校验",
              "> 会话有效：demo-user ✓",
              "> 来源页面校验：未启用",
              "> CSRF Token：缺失",
              "▶ 按会话身份执行模拟操作",
              "! 用户本人并未在银行页面确认"
            ),
            request: lines("POST /transfer", "Cookie: sid=demo-session", "to=DEMO-ACCOUNT&points=10"),
            response: lines(
              "200 OK",
              `{"ok":true,"message":"已向 DEMO-ACCOUNT 转出 10 个演示积分"}`
            ),
            highlight: "服务端只认会话，没有验证请求是否来自自己的页面，于是执行了操作。",
            caption: "银行接受了请求并完成了一次演示积分转账，而用户并没有在银行页面点击确认。",
            risk: "真实场景中，这类操作可能是转账、改邮箱、授权应用或删除数据。"
          },
          {
            title: "防御对比：Token + SameSite + 来源校验",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的转账接口",
              "> SameSite=Strict 的会话 Cookie",
              "▶ CSRF Token：通过 ✓",
              "> Origin：bank.example ✓",
              "✓ 无令牌的跨站请求被 403 拒绝"
            ),
            request: lines("POST /transfer", "Cookie: sid=demo-session", "to=DEMO-ACCOUNT&points=10"),
            response: lines("403 Forbidden", `{"ok":false,"message":"请求校验失败"}`),
            highlight: "第三方页面拿不到 CSRF Token，浏览器也不会在严格 SameSite 下自动发送 Cookie。",
            caption: "修复后，没有令牌的跨站请求被直接拒绝，用户的操作重新由本人确认。",
            risk: "防御生效：CSRF Token + SameSite + 来源校验；高风险操作再加二次验证。"
          }
        ]
      }
    },

    "ssrf": {
      id: "ssrf",
      name: "服务端请求伪造",
      en: "Server-Side Request Forgery (SSRF)",
      layer: "application",
      category: "access-control",
      severity: "high",
      summary: "服务端替用户去访问一个 URL，却没限制能去哪里；输入随之把请求引向内网，让服务器成为访问内部资源的跳板。",
      keywords: ["SSRF", "服务端请求伪造", "内网", "URL", "链接预览", "Webhook", "出网"],
      principle: `链接预览、头像抓取、Webhook 测试、图片下载等功能，通常由服务端向用户提供的地址发起请求。如果服务端对目标地址没有限制，用户就可以让服务器替自己访问本不能被外部访问的内部服务。

即使限制了“必须以 http 开头”，还可能被重定向、DNS 解析变化或备用地址格式绕过。可靠的防御需要对目标做允许列表、解析并校验最终地址、阻断内网与保留地址段，并通过出网代理集中管控。`,
      attackSteps: [
        "找到会替用户发起请求的功能：链接预览、头像抓取、Webhook 测试、图片下载等。",
        "在授权靶场用公开示例域名建立基线，观察服务端是否回显抓取结果。",
        "在靶场内把目标改为模拟内网主机，观察服务端能否访问或产生访问记录。",
        "只验证连通性，不读取真实内网敏感数据，也不扫描其他地址。",
        "验证修复：URL 允许列表、最终地址校验、重定向控制、阻断私有地址与出网代理。"
      ],
      caseStudies: [
        {
          title: "「快阅」链接预览（虚构）",
          scene: "预览服务会抓取用户提交的链接并回显标题。测试者在靶场中把地址指向模拟内网的状态页，预览结果里出现了内部服务名称和一个仅供演示的占位令牌。",
          lesson: "当服务器替用户访问 URL 时，必须把“用户可访问的范围”和“服务器可访问的范围”分开考虑。"
        },
        {
          title: "图片导入只校验了开头（虚构）",
          scene: "上传图片的接口只检查 URL 是否以 http 开头，便允许重定向到内部模拟服务。测试发现，跳转后的最终地址没有被重新校验。",
          lesson: "只校验第一次解析的地址并不够；每一次重定向后的目标都需要重新判断。"
        }
      ],
      impact: "攻击者可能读取内部服务的响应、探测内网拓扑、访问仅限本机或内网的管理接口。若服务器拥有云环境或内部系统的临时凭据，影响会进一步扩大。",
      defenses: [
        "对可访问的目标使用明确允许列表，默认拒绝不在范围内的地址。",
        "解析 DNS 后检查最终地址，阻断回环、私有与保留地址段，并防止解析结果变化。",
        "限制或禁用重定向，若必须支持则对每一跳重新校验目标。",
        "通过专用出网代理访问外部资源，把可访问范围集中管理。",
        "让发起请求的服务使用最小权限，避免持有不必要的内网凭据。",
        "对抓取失败、异常目标和大量失败请求做监控与告警。"
      ],
      demo: {
        title: "一个链接预览，为什么能读到内网状态页",
        steps: [
          {
            title: "正常预览：抓取公开演示页",
            scene: "浏览器 · 链接预览",
            terminal: lines(
              "$ POST /preview",
              "> url = https://public.example/hello",
              "▶ 预览服务发起服务端请求",
              "✓ 200 OK · 标题：Hello from demo",
              "> 页面摘要已返回"
            ),
            request: lines("POST /preview", `{"url":"https://public.example/hello"}`),
            response: lines("200 OK", `{"title":"Hello from demo","summary":"公开演示页面"}`),
            highlight: "预览服务代表用户去访问公开页面，功能正常。",
            caption: "用户提交了一个公开演示链接，服务端抓取并返回了页面标题。",
            risk: "此时目标在允许范围内，风险取决于服务端是否限制目标地址。"
          },
          {
            title: "输入触发：把目标换成了内网地址",
            scene: "浏览器 · 链接预览",
            terminal: lines(
              "$ 收到新的预览请求",
              "> url = http://internal.example/status",
              "▶ 目标指向一个仅内部可访问的演示主机",
              "! 服务端尚未校验目标范围"
            ),
            request: lines("POST /preview", `{"url":"http://internal.example/status"}`),
            response: "等待抓取…",
            highlight: "URL 来自用户输入，但最终由服务器去访问。",
            caption: "测试者在授权靶场里把链接改成了一个模拟内网地址。",
            risk: "如果服务器能访问这个地址，用户就能借助服务器“看到”内网。"
          },
          {
            title: "服务端变化：未限制目标就发起请求",
            scene: "网络 · 抓取链路",
            terminal: lines(
              "$ 预览服务发起服务端请求",
              "> 目标：http://internal.example/status",
              "▶ 校验只检查了“是否像一个 URL”",
              "! 未拦截内网域名与私有地址",
              "> 请求成功到达内部演示服务"
            ),
            request: lines("GET http://internal.example/status", "Host: internal.example", "From: preview-service"),
            response: "内部演示服务返回 200",
            highlight: "预览服务站在服务器所在网络里，帮用户访问了内部目标。",
            caption: "服务端没有限制目标范围，请求从服务器出发，顺利到达了模拟内网。",
            risk: "服务器成为了跳板。真实内网中可能有管理后台、元数据接口或数据库管理端口。"
          },
          {
            title: "结果：内网响应被回显",
            scene: "终端 · 预览服务",
            terminal: lines(
              "$ 预览结果",
              "▶ 内部状态：ok",
              "! 返回内容包含内部服务名与演示令牌",
              "> 摘要被直接展示给外部用户",
              "! 用户没有直接访问内网，却看到了内网数据"
            ),
            request: lines("POST /preview", `{"url":"http://internal.example/status"}`),
            response: lines(
              "200 OK",
              `{"title":"Internal status","service":"internal-demo","token":"DEMO_INTERNAL_ONLY"}`
            ),
            highlight: "服务端把内网响应当成普通页面摘要返回给了外部用户。",
            caption: "预览页面显示了模拟内网的状态和一个仅供演示的占位令牌。",
            risk: "如果这是云环境元数据或内部管理接口，可能泄露凭据并导致更大范围的入侵。"
          },
          {
            title: "防御对比：允许列表 + 最终地址校验",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的预览服务",
              "> 允许列表：public.example、docs.example",
              "▶ 解析目标地址并检查是否为私有/保留地址",
              "✗ internal.example 不在允许列表内",
              "✓ 返回 400，不发起请求"
            ),
            request: lines("POST /preview", `{"url":"http://internal.example/status"}`),
            response: lines("400 Bad Request", `{"ok":false,"message":"目标地址不在允许范围内"}`),
            highlight: "请求在服务端发起之前就被拒绝，重定向后的地址也必须重新校验。",
            caption: "修复后，内网目标被直接拒绝，预览服务只能访问白名单里的公开站点。",
            risk: "防御生效：允许列表 + 私网地址阻断 + 重定向校验 + 集中出网代理。"
          }
        ]
      }
    },

    "buffer-overflow": {
      id: "buffer-overflow",
      name: "缓冲区溢出",
      en: "Buffer Overflow",
      layer: "system",
      category: "memory-and-data-trust",
      severity: "high",
      summary: "程序把超过缓冲区容量的数据写了进去，覆盖相邻内存；轻则崩溃，重则让攻击者影响程序的控制流。",
      keywords: ["缓冲区", "内存", "栈", "溢出", "边界检查", "C", "内存安全"],
      principle: `程序常用固定长度的内存区域保存字符串或数据包。如果复制数据前没有检查长度，多出来的字节就会写到相邻内存中，这就是缓冲区溢出。栈上的溢出可能覆盖返回地址等控制信息，堆上的溢出则可能破坏其他对象或管理结构。

后果取决于数据、布局和保护机制：有时只是进程崩溃，有时攻击者可能借此改变程序行为。使用内存安全语言、有界复制、输入长度限制和编译器保护，可以显著降低风险。`,
      attackSteps: [
        "在授权靶场审查处理字符串、数据包或用户输入的函数，观察是否限制长度。",
        "用超长但无害的测试输入触发异常，只观察程序是否崩溃或行为改变。",
        "在调试视图中确认越界写入了哪些相邻元数据，并记录证据。",
        "不构造提权或执行代码的载荷，只证明崩溃与内存破坏的存在。",
        "验证修复：边界检查、安全复制函数、编译器保护以及内存安全语言。"
      ],
      caseStudies: [
        {
          title: "「回声」设备固件的昵称字段（虚构）",
          scene: "教学固件为昵称准备了 8 字节缓冲区。测试人员提交了 18 字节的演示字符串，设备在保存时崩溃。调试日志显示相邻的栈数据被覆盖。",
          lesson: "输入长度限制不能只靠前端。只要底层复制函数不检查边界，短字符串也能造成内存破坏。"
        },
        {
          title: "旧版日志解析器（虚构）",
          scene: "一个模拟日志解析器先读取“长度字段”，再按该长度复制数据，却没有校验它是否超过目标缓冲区。构造的超长日志让解析进程异常退出。",
          lesson: "长度字段同样不可信。所有来自外部的长度都必须与缓冲区容量和剩余数据量做交叉校验。"
        }
      ],
      impact: "可能导致服务崩溃、数据损坏，严重时攻击者能够影响程序执行流程。对于设备、工控或嵌入式场景，拒绝服务本身就可能造成物理后果。",
      defenses: [
        "复制数据前检查源长度与目标容量，使用有界复制函数并明确截断或拒绝策略。",
        "优先选择内存安全语言；无法避免时，对 C/C++ 代码做严格评审与模糊测试。",
        "启用栈保护、地址空间布局随机化等编译器与操作系统缓解措施。",
        "对外部输入的长度、编码和结构做校验，拒绝明显超限的请求。",
        "把解析、转换等高危逻辑放到低权限、隔离的进程中运行。",
        "对崩溃与异常退出建立监控，并保留足够的排查信息。"
      ],
      demo: {
        title: "18 字节的昵称，如何写穿 8 字节的缓冲区",
        steps: [
          {
            title: "正常昵称：4 字节写入 8 字节缓冲区",
            scene: "浏览器 · 昵称设置",
            terminal: lines(
              "$ POST /profile",
              `> name = "demo"（4 字节）`,
              "▶ 栈缓冲区：[ demo ][ 空闲 ][ 空闲 ]",
              "✓ 保存成功"
            ),
            request: lines("POST /profile", `{"name":"demo"}`),
            response: lines("200 OK", `{"ok":true,"name":"demo"}`),
            highlight: "输入长度小于缓冲区容量，数据被安全地放进预留空间。",
            caption: "用户在演示资料页把昵称设为 demo，服务端正常保存。",
            risk: "此时一切正常，风险取决于服务端是否检查输入长度。"
          },
          {
            title: "输入触发：昵称远远超过缓冲区容量",
            scene: "浏览器 · 昵称设置",
            terminal: lines(
              "$ 收到昵称",
              `> name = "overflow-demo-user"`,
              "> 长度：18 字节",
              "▶ 服务端准备调用不检查长度的复制函数",
              "! 缓冲区只有 8 字节"
            ),
            request: lines("POST /profile", `{"name":"overflow-demo-user"}`),
            response: "等待服务端处理…",
            highlight: "输入长度超过缓冲区容量，但程序还没有做任何检查。",
            caption: "测试者提交了一个 18 字节的演示昵称，而服务端只为缓冲区预留了 8 字节。",
            risk: "如果复制函数不检查长度，超出部分就会写到缓冲区之外。"
          },
          {
            title: "服务端变化：复制越过缓冲区边界",
            scene: "终端 · 内存视图",
            terminal: lines(
              "$ 教学代码（错误示例）：strcpy(profile.name, input);",
              "▶ 缓冲区容量：8 字节 · 输入长度：18 字节",
              "> 字节 1–8 写入缓冲区",
              "! 字节 9–18 继续写入相邻栈内存（模拟）"
            ),
            request: lines("POST /profile", `{"name":"overflow-demo-user"}`),
            response: "写入内存中…",
            highlight: "strcpy 不接收目标容量，超过 8 字节的部分继续向后写。",
            caption: "服务端调用了不检查长度的复制函数，多出来的 10 个字节覆盖了相邻内存。",
            risk: "相邻内存里可能有其他变量、指针或函数返回地址，后果不可预测。"
          },
          {
            title: "结果：相邻返回地址被覆盖，进程崩溃",
            scene: "终端 · 内存视图",
            terminal: lines(
              "$ 内存状态（模拟）",
              "▶ 相邻返回地址：已被覆盖",
              "! 函数返回时跳到了非法位置",
              "! 进程异常退出（模拟）",
              "> 客户端收到 500"
            ),
            request: lines("GET /profile", "Cookie: session=demo-session"),
            response: lines("500 Internal Server Error", `{"ok":false,"message":"服务暂时不可用"}`),
            highlight: "返回地址被破坏后，函数返回时无法回到正确位置，进程崩溃。",
            caption: "昵称保存后服务进程异常退出，演示客户端收到了 500 错误。",
            risk: "在缺少保护、且攻击者能精细控制数据时，这类缺陷可能被用于影响程序执行流程。"
          },
          {
            title: "防御对比：边界检查 + 安全复制",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的保存逻辑",
              "▶ 读取长度并与缓冲区容量比较",
              "✗ 18 字节 > 8 字节，拒绝写入",
              "> 使用有界复制并保留结束符",
              "✓ 返回 400，进程保持稳定"
            ),
            request: lines("POST /profile", `{"name":"overflow-demo-user"}`),
            response: lines("400 Bad Request", `{"ok":false,"message":"昵称不能超过 8 个字节"}`),
            highlight: "长度检查在复制之前完成，超长输入不会进入内存写入路径。",
            caption: "修复后，超长昵称被安全拒绝，进程不再崩溃。",
            risk: "防御生效：边界检查 + 有界复制 + 编译器保护；内存安全语言能从根源规避此类问题。"
          }
        ]
      }
    },

    "insecure-deserialization": {
      id: "insecure-deserialization",
      name: "不安全反序列化",
      en: "Insecure Deserialization",
      layer: "system",
      category: "memory-and-data-trust",
      severity: "high",
      summary: "当程序把不可信的序列化数据恢复成对象时，数据里的类型和字段可能影响对象构造，触发意料之外的行为。",
      keywords: ["反序列化", "对象", "序列化", "Cookie", "类型白名单", "RPC", "对象注入"],
      principle: `为了在请求之间保存状态，或让不同服务交换数据，程序会把对象序列化成字符串、字节流或 JSON，之后再恢复。如果反序列化器根据不可信输入决定创建什么类型，并自动调用构造方法或特殊方法，攻击者就可能用数据中的类型信息影响程序行为。

问题不只在某一种格式。原生对象序列化、模板引擎的对象恢复、消息队列中的类型字段，都可能成为入口。更安全的设计是：只接受明确的数据结构（DTO），使用签名或加密保护完整性，尽量用简单的 JSON 并严格校验字段。`,
      attackSteps: [
        "识别哪些 cookies、隐藏字段、消息或 RPC 参数会被服务端反序列化。",
        "在授权靶场中被允许的测试账号下观察数据格式，理解其中的类型与字段。",
        "只做无害的类型/字段替换测试，观察是否出现类型混淆或异常行为。",
        "不构造命令执行链或攻击工具；验证到“类型可被影响”即可停止。",
        "验证修复：签名、类型白名单、数据契约校验，以及不反序列化不可信对象。"
      ],
      caseStudies: [
        {
          title: "「口味测试」偏好 Cookie（虚构）",
          scene: "演示应用把主题偏好对象直接序列化后存入 Cookie。测试者把类型名改为一个演示任务类，服务端恢复对象时触发了意外的导出日志。",
          lesson: "Cookie 是客户端可修改的数据。凡是不可信数据，都不应该直接决定服务端创建什么对象。"
        },
        {
          title: "消息队列里的类型字段（虚构）",
          scene: "一个模拟任务系统允许消息里携带类型名，消费者据此实例化处理器。测试环境把类型改成了另一个演示处理器，触发了非预期任务。",
          lesson: "信任边界不只在浏览器。内部消息如果可能被外部影响，同样需要类型白名单与数据校验。"
        }
      ],
      impact: "可能导致非预期的对象创建、业务逻辑被绕过，严重时攻击者可以借此影响程序执行流程。即使没有立即造成泄露，类型混淆也可能破坏系统的一致性。",
      defenses: [
        "不要把不可信数据直接反序列化成可执行对象，优先使用纯数据结构与显式映射。",
        "对反序列化的类型使用白名单，只允许预期的 DTO 或类。",
        "用签名或加密保护 Cookie、令牌等客户端数据，并在服务端验证完整性。",
        "为 JSON 等格式定义严格的 schema，校验字段类型、长度和额外字段。",
        "升级并正确配置反序列化组件，避免使用默认不安全的对象恢复特性。",
        "把解析和对象构造放到低权限进程中，限制其可访问的文件与网络资源。"
      ],
      demo: {
        title: "一个偏好 Cookie，如何决定服务端创建什么对象",
        steps: [
          {
            title: "正常偏好：只恢复一个主题对象",
            scene: "浏览器 · 外观设置",
            terminal: lines(
              "$ GET /prefs?theme=dark",
              "> 服务端准备偏好对象",
              "▶ Set-Cookie: prefs=ThemePreference(theme=dark)",
              "✓ 浏览器保存偏好，页面显示深色主题"
            ),
            request: "GET /prefs?theme=dark",
            response: lines("200 OK", "Set-Cookie: prefs=ThemePreference(theme=dark)"),
            highlight: "服务端预期 Cookie 里只有 ThemePreference 这一种类型。",
            caption: "用户选择深色主题，浏览器保存了一个序列化后的偏好对象。",
            risk: "风险在于：这个 Cookie 完全由客户端保存，用户可以修改它。"
          },
          {
            title: "输入触发：类型名被替换",
            scene: "浏览器 · 外观设置",
            terminal: lines(
              "$ 浏览器重新提交偏好",
              "> prefs=SimulatedTask(action=export)",
              "▶ 用户可控的 Cookie 被送回服务端",
              "! 类型名由客户端决定"
            ),
            request: lines("GET /account", "Cookie: prefs=SimulatedTask(action=export)"),
            response: "等待服务端恢复对象…",
            highlight: "测试者把类型从偏好对象换成了一个模拟任务对象。",
            caption: "在本地靶场中，测试者修改了 Cookie 里的序列化内容。",
            risk: "如果服务端盲目按数据里的类型恢复对象，就会创建预期之外的对象。"
          },
          {
            title: "服务端变化：未限制类型就进行反序列化",
            scene: "终端 · 对象恢复",
            terminal: lines(
              "$ 反序列化 Cookie",
              "▶ 读取类型：SimulatedTask",
              "! 未做类型白名单",
              "> 实例化非预期对象并触发其方法"
            ),
            request: lines("GET /account", "Cookie: prefs=SimulatedTask(action=export)"),
            response: "对象恢复中…",
            highlight: "类型来自不可信数据，服务端却允许它决定要恢复的类。",
            caption: "服务端没有检查类型，直接恢复了测试者指定的对象，并触发了它的方法。",
            risk: "对象构造过程可能产生副作用，这时“数据”已经变成了“行为”。"
          },
          {
            title: "结果：意外任务被触发",
            scene: "终端 · 对象恢复",
            terminal: lines(
              "$ 对象方法被调用",
              "▶ 意外事件：执行了 export 演示任务",
              "! 用户只是想改主题，却触发了后台动作",
              "> 响应仍然返回 200，表面看不出异常"
            ),
            request: lines("GET /account", "Cookie: prefs=SimulatedTask(action=export)"),
            response: lines(
              "200 OK",
              `{"theme":"dark","event":"模拟导出任务已触发"}`
            ),
            highlight: "服务端把不可信数据里的类型当成了可信控制信息。",
            caption: "偏好页面看起来正常，但后台触发了一个与主题无关的演示任务。",
            risk: "真实应用中，这类行为可能涉及数据读取、配置修改，甚至更严重的影响。"
          },
          {
            title: "防御对比：签名 Cookie + DTO 白名单",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的偏好恢复",
              "▶ 校验 Cookie 签名：失败",
              "! 允许的类型只有 ThemePreference",
              "✓ 丢弃不可信内容，使用默认主题",
              "> 不再按客户端提供的类型创建对象"
            ),
            request: lines("GET /account", "Cookie: prefs=SimulatedTask(action=export)"),
            response: lines(
              "200 OK",
              `{"theme":"light","notice":"偏好无效，已恢复默认设置"}`
            ),
            highlight: "签名阻止篡改，类型白名单阻止非预期对象，两步都在构造对象之前。",
            caption: "修复后，被修改的 Cookie 无法通过校验，服务端安全地使用了默认偏好。",
            risk: "防御生效：完整性签名 + 类型白名单 + 数据契约校验。"
          }
        ]
      }
    },

    "mitm": {
      id: "mitm",
      name: "中间人攻击",
      en: "Man-in-the-Middle Attack",
      layer: "network",
      category: "communication-and-availability",
      severity: "high",
      summary: "通信双方以为在直接对话，流量却经过了一个不可信的中间节点；没有可靠加密时，内容可能被读取或篡改。",
      keywords: ["中间人", "MITM", "HTTPS", "TLS", "证书", "HSTS", "公共 Wi-Fi", "明文"],
      principle: `在不可信网络上，数据包会经过路由器、热点或运营商设备。如果通信使用明文协议，路径上的节点就能读取甚至修改内容。攻击者也可能通过伪造热点、篡改网络配置等方式把自己放进通信路径。

TLS 能保护内容并验证服务端身份，但前提是客户端正确校验证书、应用强制使用 HTTPS。证书告警被忽略、明文降级、错误配置的代理，都会重新打开中间人的空间。`,
      attackSteps: [
        "检查应用在不可信网络中的通信方式：是否强制 HTTPS、是否校验服务端证书。",
        "在受控实验网络中观察客户端与服务端之间的协议与内容是否存在明文。",
        "评估哪些字段会在未加密链路中暴露，以及响应被篡改会产生什么影响。",
        "不拦截真实用户流量，不在生产设备上安装用于监听的证书。",
        "验证修复：强制 HTTPS、HSTS、现代 TLS 配置与正确的证书校验。"
      ],
      caseStudies: [
        {
          title: "「木棉咖啡」的公共 Wi-Fi（虚构）",
          scene: "教学环境中的演示商城只提供 HTTP 登录。连接到模拟公共热点后，实验日志显示登录表单内容和会话 Cookie 以明文经过网络节点。",
          lesson: "公共网络本身不是问题，明文协议才是。应用应强制 HTTPS，用户也不应忽略证书告警。"
        },
        {
          title: "被忽略的证书警告（虚构）",
          scene: "一个内部工具的测试环境使用了自签名证书。测试人员发现部分客户端会直接忽略验证失败继续连接。若网络被劫持，客户端无法分辨真正的服务端。",
          lesson: "证书校验不是“有加密就够了”。跳过校验等于给中间人打开了门。"
        }
      ],
      impact: "可能导致登录凭据、会话令牌、个人信息在链路上泄露，或让用户看到被篡改的页面。对于金融、医疗等场景，还可能引发欺诈和合规事故。",
      defenses: [
        "全站强制 HTTPS，并启用 HSTS，避免用户被降级到明文连接。",
        "正确校验证书链、域名与有效期，不为自签名测试证书关闭验证。",
        "禁用过时的 TLS/SSL 版本与弱密码套件，定期更新服务端配置。",
        "对敏感应用可评估证书固定或证书透明度监控，但要规划好更新与应急。",
        "在公共网络中使用可信 VPN 或组织提供的安全访问通道。",
        "监控证书到期与异常签发，及时处理浏览器和客户端的证书错误。"
      ],
      demo: {
        title: "同一条 Wi-Fi 链路，明文与 TLS 的差别",
        steps: [
          {
            title: "用户打开明文商城页面",
            scene: "浏览器 · 商城首页",
            terminal: lines(
              "$ 打开 http://shop.example",
              "▶ 连接使用明文 HTTP",
              "> 请求路径与表单内容可被链路观察",
              "✓ 页面加载成功"
            ),
            request: "GET http://shop.example/login",
            response: lines("200 OK", "HTML 登录页面（模拟）"),
            highlight: "HTTP 不提供加密，页面能打开，但内容在链路上没有保护。",
            caption: "用户在公共网络上打开了一个只支持 HTTP 的演示商城。",
            risk: "浏览器地址栏没有锁形标识，但页面看起来正常，用户很容易忽略这一点。"
          },
          {
            title: "网络路径：流量经过不可信节点",
            scene: "网络 · 公共 Wi-Fi",
            terminal: lines(
              "$ 路径：浏览器 → 公共 Wi-Fi 节点 → shop.example",
              "▶ 流量经过不受控的中间节点",
              "> 当前协议：HTTP（未加密）",
              "! 中间节点可以观察内容"
            ),
            request: "GET http://shop.example/login",
            response: "链路中继中…",
            highlight: "用户以为自己在直接和商城通信，实际流量经过了中间节点。",
            caption: "演示网络显示，请求先经过了公共 Wi-Fi 节点，再到达商城。",
            risk: "如果节点由攻击者控制，它可以读取、记录甚至修改经过的数据。"
          },
          {
            title: "中间节点读取明文内容",
            scene: "终端 · 中间节点",
            terminal: lines(
              "$ 中间节点日志（模拟）",
              "▶ 明文请求可见：GET /login",
              "> 表单字段：user=lin&password=••••••",
              "! 会话 Cookie 也以明文形式出现",
              "! 中间节点可记录或改写内容"
            ),
            request: lines("GET http://shop.example/login", "Cookie: sid=demo-session"),
            response: "中间节点转发请求",
            highlight: "没有加密时，路径中间的节点可以直接看到请求内容。",
            caption: "模拟中间节点记录了登录表单和会话 Cookie。",
            risk: "真实环境下，泄露的会话令牌可能被用来直接登录受害者账号。"
          },
          {
            title: "结果：页面内容被篡改",
            scene: "浏览器 · 商城首页",
            terminal: lines(
              "$ 浏览器收到响应",
              "▶ 页面内容被中间节点替换（模拟）",
              "! 用户看到的是一个伪造的登录提示",
              "> 地址栏仍然是 http://shop.example"
            ),
            request: "GET http://shop.example/login",
            response: lines("200 OK", "模拟页面：请重新输入口令", "页面内容已被替换"),
            highlight: "中间节点不只可以读，也可以改写返回给用户的页面。",
            caption: "用户看到的页面被替换成了伪造内容，但地址栏没有任何变化。",
            risk: "这为钓鱼和凭据窃取创造了条件，且用户很难通过地址栏察觉。"
          },
          {
            title: "防御对比：HTTPS + HSTS + 证书校验",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的连接",
              "▶ https://shop.example · TLS 握手完成",
              "> 证书域名匹配、签发链可信",
              "> HSTS 要求后续请求使用 HTTPS",
              "✓ 中间节点只能看到加密后的流量"
            ),
            request: "GET https://shop.example/login",
            response: lines("200 OK", "HTML 登录页面（TLS 加密）", "certificate: valid（模拟）"),
            highlight: "TLS 保护了内容，证书校验帮助客户端确认对端身份。",
            caption: "启用 HTTPS 后，同样的页面在链路上只呈现加密流量，内容也不再能被随意替换。",
            risk: "防御生效：强制 HTTPS + HSTS + 正确校验证书 + 现代 TLS 配置。"
          }
        ]
      }
    },

    "ddos": {
      id: "ddos",
      name: "分布式拒绝服务",
      en: "Distributed Denial of Service (DDoS)",
      layer: "network",
      category: "communication-and-availability",
      severity: "high",
      summary: "大量分布式请求同时涌向服务，把带宽、连接池或计算资源耗尽，让正常用户无法访问。",
      keywords: ["DDoS", "拒绝服务", "可用性", "流量", "连接池", "限流", "清洗", "容量"],
      principle: `拒绝服务攻击的目标不是窃取数据，而是让服务不可用。攻击者可能利用大量被控制的设备，或直接发起海量请求，从带宽、连接数、CPU、内存等维度消耗共享资源。

应用层请求也可能很“昂贵”：一次搜索或导出消耗大量计算，即使流量不大，也能拖垮工作线程。防御需要分层：入口清洗与限流、应用内超时和熔断、容量与自动扩容、降级策略，以及清晰的应急响应。`,
      attackSteps: [
        "从防御视角识别会消耗大量共享资源的功能：搜索、导出、登录、图片处理等。",
        "攻击者可能汇聚大量分布式请求，使带宽、连接池或计算资源饱和（仅作概念说明，不提供实施方法）。",
        "观察响应变慢、连接被占满、正常用户看到 503 或超时的过程。",
        "区分流量型与应用层攻击，判断哪些监控指标最先异常。",
        "启动限流、清洗、扩容、降级与应急响应，并在事后复盘容量假设。"
      ],
      caseStudies: [
        {
          title: "「潮汐视频」直播开场（虚构）",
          scene: "一场大型直播开始前，演示平台的入口带宽被模拟峰值流量占满。观众数量没有达到预期，但登录和播放页面持续超时，说明容量假设与实际流量模型不匹配。",
          lesson: "可用性问题不一定是代码漏洞。容量规划、入口防护和降级预案同样属于安全建设。"
        },
        {
          title: "登录接口的慢请求（虚构）",
          scene: "一个演示登录接口会执行复杂的口令哈希。少量并发请求就让工作线程耗尽，正常用户开始排队。流量并不大，但每个请求都很“贵”。",
          lesson: "应用层拒绝服务看的是每请求成本。限流、缓存与并发控制需要针对高成本接口单独设计。"
        }
      ],
      impact: "正常用户无法登录、下单或查看内容，业务中断并可能造成收入损失。持续攻击还会消耗应急人力，损害品牌信任。若关键基础设施受影响，后果可能超出商业范围。",
      defenses: [
        "为入口配置流量清洗、CDN/Anycast 与基础的 DDoS 防护能力。",
        "对登录、搜索、导出等高成本接口做速率限制、并发控制与缓存。",
        "设置合理的超时、重试预算与熔断策略，避免故障在服务间扩散。",
        "建立容量基线与自动扩容机制，并准备可切换的降级页面。",
        "监控入口流量、错误率、延迟与资源水位，配置分级告警。",
        "制定并演练应急预案，明确何时启动清洗、限流、扩容与对外沟通。"
      ],
      demo: {
        title: "从 60 到 5000 请求/秒：入口如何被压垮，又如何恢复",
        steps: [
          {
            title: "基线：正常流量稳定",
            scene: "终端 · 监控面板",
            terminal: lines(
              "$ 基线流量",
              "> 60 req/s（模拟）",
              "▶ 平均响应 42 ms",
              "✓ 错误率 0% · 连接池使用 12%"
            ),
            request: "GET /live/101（模拟流量）",
            response: lines("200 OK", "视频信息与分片地址"),
            highlight: "这是正常业务基线，所有指标都在健康范围内。",
            caption: "直播开始前，演示服务的流量和响应时间都很平稳。",
            risk: "风险尚未出现，但容量规划需要以这样的基线为参照。"
          },
          {
            title: "流量变化：大量模拟请求涌向入口",
            scene: "网络 · 流量入口",
            terminal: lines(
              "$ 入口流量",
              "▶ 来源：大量模拟客户端（教学模拟）",
              "! 请求速率快速上升",
              "> 入口带宽接近上限",
              "! 本演示不指向真实站点，也不生成真实攻击流量"
            ),
            request: "大量模拟请求（仅演示）",
            response: "入口排队时间上升",
            highlight: "请求从多个方向同时到达，入口的共享资源开始被消耗。",
            caption: "演示用模拟数据展示请求速率从 60 上升到数千的瞬间。",
            risk: "真实攻击会利用被控制的设备网络；本演示只用数字和图形表达影响。"
          },
          {
            title: "服务端变化：连接池与工作线程饱和",
            scene: "终端 · 应用服务",
            terminal: lines(
              "$ 应用监控",
              "▶ 连接池：已满（模拟）",
              "! 工作线程：全部忙碌",
              "> 请求队列持续增长",
              "! 新请求开始超时"
            ),
            request: "GET /live/101",
            response: "503 Service Unavailable（部分请求）",
            highlight: "应用处理不过来，即使服务器还没宕机，新请求也无法得到响应。",
            caption: "服务端连接池和线程被占满，正常请求开始排队并超时。",
            risk: "如果高成本接口没有限流，少量请求也可能造成同样的耗尽。"
          },
          {
            title: "结果：正常用户看到 503",
            scene: "浏览器 · 直播页",
            terminal: lines(
              "$ 正常用户访问",
              "▶ 页面加载失败",
              "! 503 Service Unavailable",
              "> 视频无法播放，评论区也无法打开"
            ),
            request: "GET /live/101",
            response: lines("503 Service Unavailable", "页面：服务繁忙，请稍后再试"),
            highlight: "可用性受到影响，正常用户的访问被攻击流量挤占。",
            caption: "演示普通观众打开直播页时只看到“服务繁忙”，业务已经中断。",
            risk: "拒绝服务的影响直接体现在可用性上；它不需要读取任何数据就能造成损失。"
          },
          {
            title: "防御对比：限流、清洗、扩容与降级",
            scene: "网络 · 流量清洗",
            terminal: lines(
              "$ 入口防护（教学模拟）",
              "> 识别异常来源，启用速率限制",
              "▶ 清洗节点过滤模拟洪峰",
              "> 普通用户请求进入高优先级队列",
              "> 降级静态页与自动扩容就绪",
              "✓ 正常流量响应恢复到 60 ms（模拟）"
            ),
            request: "GET /live/101（正常用户）",
            response: lines("200 OK", "正常用户可继续观看", "异常请求被限流（模拟）"),
            highlight: "不是所有请求都同等重要：入口清洗优先保障正常用户。",
            caption: "修复后的演示中，入口清洗、限流和降级策略让正常用户重新能够访问。",
            risk: "防御生效：入口清洗 + 限流 + 熔断降级 + 扩容 + 监控演练。"
          }
        ]
      }
    },

    "supply-chain": {
      id: "supply-chain",
      name: "软件供应链故障",
      en: "Software Supply Chain Failures",
      layer: "modern",
      category: "supply-chain-and-configuration",
      severity: "high",
      summary: "应用的信任不只在自己写的代码里；依赖包、构建机、制品仓库或发布凭据中的任何一个环节出问题，都可能把风险带进生产环境。",
      keywords: ["供应链", "依赖", "开源", "构建", "CI/CD", "制品", "SBOM", "签名", "镜像"],
      principle: `现代应用由大量第三方依赖、容器镜像、构建工具和发布流水线组成。开发者信任这些组件，构建系统信任开发者的提交，生产环境又信任构建产物。只要其中一个环节被污染，影响就可能沿着信任链传给所有下游使用者。

常见情形包括：依赖名被仿冒、维护者账号被劫持、构建机持有过大的凭据、安装脚本在无约束环境中执行、制品缺少签名与来源验证。供应链安全的目标不是“不信任任何人”，而是让每一段信任都可验证、可追溯、可限制。`,
      attackSteps: [
        "盘点直接与间接依赖、构建工具、镜像来源和发布凭据，找出信任链上的薄弱环节。",
        "攻击者可能通过仿冒包名、劫持维护者账号或污染构建产物进入供应链（仅作概念说明）。",
        "被污染的依赖可能在安装、构建或运行时产生意外行为，并沿制品传播给下游。",
        "使用软件物料清单（SBOM）与来源证明追溯组件和构建过程。",
        "验证修复：内部仓库、锁定版本、最小权限构建、安装脚本限制与签名校验。"
      ],
      caseStudies: [
        {
          title: "「云朵工具箱」的同名依赖（虚构）",
          scene: "团队内部有一个包名，但只在公共仓库发布过同名演示包。构建机解析依赖时拉取了公共包，安装脚本在构建环境中读取了演示变量。",
          lesson: "内部包名与公共仓库之间可能发生命名混淆。应从受控源安装、锁定来源并限制构建凭据。"
        },
        {
          title: "被劫持的构建机（虚构）",
          scene: "一台演示构建机长期保存着高权限发布令牌。攻击者通过一个被污染的构建步骤获得了令牌，随后发布了带有额外内容的演示制品。",
          lesson: "构建机是高价值目标。使用短期、最小权限凭据，并对构建产物做来源验证，比只保护源代码更重要。"
        }
      ],
      impact: "一次污染可能影响所有使用该依赖或制品的下游用户，造成数据泄露、服务被篡改或大面积中断。由于风险来自“可信组件”，传统边界防护往往难以及时发现。",
      defenses: [
        "依赖从受控的内部镜像或私有仓库获取，锁定版本与来源，并校验完整性。",
        "限制依赖安装脚本的执行环境，默认不授予不必要的网络与文件权限。",
        "构建机使用短期、最小权限凭据，隔离生产发布与普通构建任务。",
        "生成并维护 SBOM，对制品进行签名与来源证明验证，再允许部署。",
        "持续扫描依赖漏洞与异常版本，建立升级和应急替换流程。",
        "把构建日志、制品仓库访问和发布操作纳入审计，异常时能够快速追溯。"
      ],
      demo: {
        title: "一个依赖安装脚本，如何进入构建流水线",
        steps: [
          {
            title: "开发引入一个演示依赖",
            scene: "终端 · 依赖安装",
            terminal: lines(
              "$ npm install demo-ui-kit@1.4.0",
              "> 解析依赖：demo-ui-kit@1.4.0",
              "▶ 从公共仓库下载依赖包",
              "> 安装生命周期脚本将自动执行",
              "✓ 本地构建通过"
            ),
            request: "GET https://registry.example/demo-ui-kit/1.4.0",
            response: lines("200 OK", "package: demo-ui-kit@1.4.0", "scripts: postinstall（存在）"),
            highlight: "依赖来自外部仓库，安装过程会自动执行包内定义的脚本。",
            caption: "一名开发者为演示项目添加了一个 UI 组件依赖，安装过程看起来一切正常。",
            risk: "依赖包里的安装脚本拥有和当前构建进程相同的权限。"
          },
          {
            title: "输入/触发：安装脚本进入构建机",
            scene: "终端 · 构建流水线",
            terminal: lines(
              "$ 构建机开始安装依赖",
              "▶ 执行依赖的 postinstall 脚本",
              "! 脚本继承了构建机的环境变量",
              "> 发现演示变量 DEMO_BUILD_TOKEN（占位符）",
              "! 未限制安装脚本的网络与文件权限"
            ),
            request: "POST https://ci.example/builds/883（模拟）",
            response: "构建步骤执行中…",
            highlight: "依赖脚本不只是“打包文件”，它在构建机上拥有执行能力。",
            caption: "流水线拉取依赖后自动执行安装脚本，而脚本可以读取构建机的环境变量。",
            risk: "如果构建机持有长期凭据，一个依赖脚本就可能成为进入供应链的入口。"
          },
          {
            title: "服务端与网络变化：凭据访问与产物污染",
            scene: "网络 · 制品仓库",
            terminal: lines(
              "$ 模拟异常行为",
              "▶ 演示脚本尝试访问构建凭据",
              "! 若凭据有效，可能读取私有仓库或发布制品",
              "> 同时向构建产物写入未审核内容",
              "! 供应链信任链被污染"
            ),
            request: "构建步骤：模拟外联请求（教学数据）",
            response: "演示防火墙记录到异常访问（模拟）",
            highlight: "被污染的构建步骤同时接触凭据和制品，风险从“一个包”扩散到“整条链路”。",
            caption: "演示脚本尝试使用构建凭据，并在构建产物中写入了额外内容。",
            risk: "真实事件中，这类行为可能持续很久才被发现，因为制品看起来仍然“构建成功”。"
          },
          {
            title: "结果：被污染的制品进入生产",
            scene: "浏览器 · 生产页面",
            terminal: lines(
              "$ 部署产物 v2.8.1",
              "▶ 页面包含未审核的模拟内容",
              "! 使用者无法从页面判断依赖是否可信",
              "> 安全团队收到异常告警"
            ),
            request: "GET https://shop.example",
            response: lines("200 OK", "页面加入模拟异常内容", "来源校验：未启用"),
            highlight: "制品一旦进入生产，下游用户看到的就已经是被污染的结果。",
            caption: "演示页面出现了未审核的额外内容，安全团队随后收到了告警。",
            risk: "影响范围可能超出单个应用：所有引用该制品的环境都会继承问题。"
          },
          {
            title: "防御对比：受控仓库 + 来源验证 + 最小权限",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的构建",
              "▶ 仅从内部镜像安装，校验锁文件完整性",
              "> 依赖脚本在受限沙箱中执行，默认拦截网络",
              "> 构建机使用短期、最小权限凭据",
              "✓ 制品签名与来源证明验证通过"
            ),
            request: "GET https://registry.internal.example/demo-ui-kit/1.4.0",
            response: lines("200 OK", "integrity: verified（模拟）", "provenance: verified（模拟）"),
            highlight: "来源被固定、执行被限制、凭据被最小化，异常构建无法悄悄进入生产。",
            caption: "修复后，依赖只能从内部镜像获取，安装脚本在受限环境中执行，制品通过签名验证后才可部署。",
            risk: "防御生效：受控仓库 + 锁文件 + 构建隔离 + 最小权限 + SBOM 与签名。"
          }
        ]
      }
    },

    "security-misconfiguration": {
      id: "security-misconfiguration",
      name: "安全配置错误",
      en: "Security Misconfiguration",
      layer: "modern",
      category: "supply-chain-and-configuration",
      severity: "high",
      summary: "代码写得再安全，一个默认口令、一个忘记关闭的调试面板，或一条过宽的存储权限，都可能把系统直接暴露出去。",
      keywords: ["配置", "调试模式", "默认口令", "CORS", "存储权限", "错误页面", "基线", "暴露面"],
      principle: `同一个应用在不同环境中的配置可能完全不同。生产环境如果启用了调试模式、保留了示例账户、开放了不必要的端口，或把详细错误直接返回给用户，就会在不改动任何业务代码的情况下扩大暴露面。

配置错误通常不是单个漏洞，而是一组“本不该存在”的状态：默认设置没改、云存储权限过宽、CORS 允许任意来源、管理接口没有鉴权、临时文件没有清理。它们容易被忽略，也容易被自动化扫描发现，因此需要以基线、自动化和持续审计来管理。`,
      attackSteps: [
        "在授权环境盘点暴露面：调试端点、管理端口、示例账户、目录列表、错误页面与存储权限。",
        "以未授权视角检查本应登录的页面是否可直接访问，错误响应是否泄露堆栈或配置。",
        "核对默认账户、示例应用与不必要端口是否仍然启用。",
        "只记录路径与响应，不下载或修改敏感内容，不扩大测试范围。",
        "按安全基线修复：关闭、鉴权、删除默认项、最小化网络暴露，并持续扫描。"
      ],
      caseStudies: [
        {
          title: "「演示站」遗留的调试面板（虚构）",
          scene: "一个演示站点上线时保留了框架调试模式。测试者在授权环境中直接访问调试路径，页面展示了环境变量、内部主机名和演示占位密钥。",
          lesson: "调试模式属于开发环境。发布流程应自动检查生产配置，而不是依赖上线前的人工记忆。"
        },
        {
          title: "公开的对象存储桶（虚构）",
          scene: "团队把备份放在一个演示用的对象存储桶里，权限被配置成允许匿名列出。安全巡检发现后，确认其中只有教学占位文件。",
          lesson: "存储的默认权限不一定安全。需要明确“谁可以读、谁可以写”，并用自动化规则持续检查。"
        }
      ],
      impact: "可能导致内部信息泄露、未授权访问管理功能，甚至为后续入侵提供入口。云环境和对象存储的配置错误还可能在短时间内暴露大量数据。",
      defenses: [
        "为生产环境建立安全配置基线，覆盖调试模式、默认账户、端口、TLS 与错误处理。",
        "部署前自动检查环境变量与框架配置，禁止把开发配置带入生产。",
        "生产环境关闭调试页面和详细堆栈，错误只返回通用信息，详情写入内部日志。",
        "管理接口和存储资源默认拒绝匿名访问，按最小权限配置角色与网络范围。",
        "对 CORS、目录列表、示例应用和临时文件做持续巡检与清理。",
        "把配置扫描纳入 CI/CD 与云安全态势管理，发现偏离时自动告警。"
      ],
      demo: {
        title: "一个忘记关闭的调试面板，如何暴露生产配置",
        steps: [
          {
            title: "部署时启用了调试模式",
            scene: "终端 · 部署日志",
            terminal: lines(
              "$ 部署完成：demo.example",
              "▶ 调试模式：ON",
              "> 访问路径：/debug",
              "! 未配置身份认证"
            ),
            request: "GET https://demo.example/debug",
            response: lines("200 OK", "调试面板已启用"),
            highlight: "开发阶段为了方便排查问题而开启的调试模式，被一起带到了生产环境。",
            caption: "演示站点部署时保留了调试模式，调试面板没有配置登录保护。",
            risk: "开发便利与生产暴露之间只隔着一个配置开关。"
          },
          {
            title: "公网入口记录到未知访问",
            scene: "网络 · 公网入口",
            terminal: lines(
              "$ 外部请求日志",
              "> 来源：未知访客（模拟）",
              "▶ GET /debug → 200 OK",
              "! 管理接口暴露在公网",
              "> 无需登录即可访问"
            ),
            request: "GET https://demo.example/debug",
            response: "200 OK · 调试面板",
            highlight: "调试入口在公网上可访问，而且没有要求身份认证。",
            caption: "演示站点收到了一条来自未知访客的请求，直接打开了调试页面。",
            risk: "任何知道路径的人都可能看到本不应公开的内部信息。"
          },
          {
            title: "调试页面展示内部配置",
            scene: "浏览器 · 调试面板",
            terminal: lines(
              "$ 调试页面渲染",
              "▶ 环境变量：数据库口令（占位符）",
              "! 内部主机名、密钥名称、版本信息可见",
              "> 页面无需登录，也没有访问审计"
            ),
            request: "GET https://demo.example/debug",
            response: lines(
              "200 OK",
              "DEBUG=true",
              "DB_PASSWORD=DEMO_PLACEHOLDER",
              "SECRET_KEY_NAME=demo/key",
              "internal-host=demo-db"
            ),
            highlight: "调试页面把环境和内部拓扑直接展示给了访问者。",
            caption: "调试面板返回了演示环境变量和内部主机名，其中口令已用占位符表示。",
            risk: "这些信息能帮助攻击者理解系统结构，并为下一步尝试提供线索。"
          },
          {
            title: "结果：内部信息成为攻击入口",
            scene: "终端 · 安全告警",
            terminal: lines(
              "$ 演示影响（模拟）",
              "▶ 配置信息被外部读取",
              "! 管理接口地址与凭据名称暴露",
              "> 可能被用于进一步的未授权访问（模拟）"
            ),
            request: "GET https://demo.example/debug",
            response: lines("200 OK", "安全团队收到暴露面告警"),
            highlight: "配置错误没有直接“执行代码”，但降低了后续攻击的门槛。",
            caption: "演示中，调试面板暴露的信息让内部管理入口变得更容易被发现。",
            risk: "如果环境变量里放的是真实密钥，泄露可能直接导致数据或云资源被访问。"
          },
          {
            title: "防御对比：关闭调试 + 密钥外置 + 基线检查",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的部署检查",
              "> 生产配置：DEBUG=false ✓",
              "▶ 调试路由未注册，访问返回 404",
              "> 密钥从密钥管理系统注入，不进入代码与页面",
              "✓ 配置基线扫描通过"
            ),
            request: "GET https://demo.example/debug",
            response: lines("404 Not Found", "页面不存在"),
            highlight: "应用层面关闭了调试，发布流程也会阻止不安全的配置进入生产。",
            caption: "修复后，调试入口不可访问，敏感配置不再出现在任何页面中。",
            risk: "防御生效：安全基线 + 发布前配置检查 + 管理接口鉴权 + 密钥管理。"
          }
        ]
      }
    },

    "cryptographic-failures": {
      id: "cryptographic-failures",
      name: "加密机制失效",
      en: "Cryptographic Failures",
      layer: "modern",
      category: "cryptography-and-identity",
      severity: "high",
      summary: "该加密的数据没有加密，或用了不合适的算法、密钥与口令存储方式；一旦数据泄露，保护几乎等于不存在。",
      keywords: ["加密", "口令", "哈希", "明文", "TLS", "密钥", "盐", "慢哈希", "Argon2"],
      principle: `加密机制用来保护数据的机密性，但“用了加密”不等于安全。常见失效包括：敏感数据以明文传输或存储、使用过时算法、口令只用快速哈希且不加盐、密钥硬编码或长期不轮换。

口令存储尤其需要专门设计：不应使用可逆加密或快速哈希，而应使用带唯一盐的慢哈希（如 Argon2id、bcrypt、scrypt），并配合多因素认证。密钥应交给密钥管理系统，按用途隔离并定期轮换。`,
      attackSteps: [
        "梳理哪些数据属于敏感数据，以及它们在传输、存储、日志和备份中的保护方式。",
        "检查是否仍使用明文 HTTP、过时算法、无盐哈希或硬编码密钥（代码审查与配置审计）。",
        "若发生数据泄露，攻击者可能离线比对常见口令，找回弱密码（仅作概念说明）。",
        "验证令牌是否可预测、退出登录后会话是否失效、密钥是否难以轮换。",
        "验证修复：现代 TLS、慢哈希、唯一盐、密钥管理与日志脱敏。"
      ],
      caseStudies: [
        {
          title: "「小岛论坛」的口令库（虚构）",
          scene: "演示论坛使用无盐快速哈希保存口令。一次模拟数据泄露后，测试团队用常见口令对照表演示了哪些账号容易被还原，没有使用真实用户密码。",
          lesson: "快速哈希适合校验文件完整性，不适合保存口令。慢哈希与唯一盐能显著提高批量还原的成本。"
        },
        {
          title: "仓库里的签名密钥（虚构）",
          scene: "一个演示项目把令牌签名密钥写进了配置文件并提交到代码仓库。密钥很长，但所有环境共用、多年未换，任何能读仓库的人都能伪造令牌。",
          lesson: "密钥的保密性、隔离与轮换，和算法强度同样重要。"
        }
      ],
      impact: "敏感数据可能被读取或伪造，用户账号面临撞库与接管风险。硬编码密钥一旦泄露，影响范围可能覆盖多个环境与系统。",
      defenses: [
        "传输层使用现代 TLS，存储层对敏感字段做加密，并明确密钥的归属与生命周期。",
        "口令使用 Argon2id、bcrypt 或 scrypt 等慢哈希，每个口令使用唯一随机盐。",
        "不要自行设计加密算法或把可逆加密当作口令存储方式。",
        "密钥放入密钥管理系统，避免硬编码，按环境隔离并定期轮换。",
        "日志、备份和导出文件同样要脱敏与访问控制，避免旁路泄露。",
        "对令牌设置合理有效期，退出登录与改密后使旧会话失效。"
      ],
      demo: {
        title: "同样的口令，为什么有的哈希一击即中",
        steps: [
          {
            title: "注册时保存口令",
            scene: "浏览器 · 注册页",
            terminal: lines(
              "$ POST /register",
              "> user = lin · password = demo-pass",
              "▶ 存储口令：hash = HASH(\"demo-pass\")",
              "! 没有随机盐，也不是慢哈希",
              "✓ 201 Created"
            ),
            request: lines("POST /register", `{"user":"lin","password":"demo-pass"}`),
            response: lines("201 Created", `{"ok":true,"user":"lin"}`),
            highlight: "演示应用对口令只做了一次快速哈希，没有加盐，也没有提高计算成本。",
            caption: "一位演示用户注册账号，服务端把口令哈希后保存。",
            risk: "问题不在“有没有哈希”，而在于这个哈希是否适合保护口令。"
          },
          {
            title: "模拟数据泄露，哈希暴露",
            scene: "终端 · 数据存储",
            terminal: lines(
              "$ 演示数据库导出（模拟）",
              "> lin → <无盐哈希>",
              "> chen → <无盐哈希>",
              "▶ 相同的口令会产生相同的哈希",
              "! 没有慢哈希，批量比对成本很低"
            ),
            request: "备份导出（教学模拟，仅展示占位符）",
            response: lines("数据行：2", "口令字段：已用占位符表示", "盐：无"),
            highlight: "没有盐时，相同口令的哈希完全相同，攻击者可以提前准备对照表。",
            caption: "在模拟泄露的演示数据中，口令字段只是无盐哈希，两个相同口令会显示同样的结果。",
            risk: "如果数据库或备份被读取，攻击者不需要访问系统就能离线尝试恢复口令。"
          },
          {
            title: "离线比对：弱哈希的成本很低",
            scene: "终端 · 离线分析（教学模拟）",
            terminal: lines(
              "$ 常见口令对照表（模拟）",
              "> demo-pass → <common-hash>",
              "▶ 命中账号 lin 的哈希",
              "! 口令被还原为 demo-pass（演示）",
              "> 没有真实口令库或破解工具参与"
            ),
            request: "对照表匹配（概念演示）",
            response: lines("账号 lin：命中", "耗时：很短（演示）"),
            highlight: "快速哈希让大量猜测可以在离线环境中完成，且不需要触发登录接口。",
            caption: "演示用占位数据说明：无盐快速哈希很容易被常见口令表命中。",
            risk: "真实场景中，攻击者随后可能用还原出的口令尝试登录用户的其他账号。"
          },
          {
            title: "结果：账号被冒用（模拟）",
            scene: "浏览器 · 登录页",
            terminal: lines(
              "$ 使用还原出的演示口令登录",
              "▶ 账号 lin 登录成功（模拟）",
              "! 用户在其他站点复用了同一口令",
              "> 会话被建立，应用无法分辨登录者是谁"
            ),
            request: lines("POST /login", `{"user":"lin","password":"demo-pass"}`),
            response: lines("200 OK", `{"ok":true,"user":"lin","notice":"模拟登录成功"}`),
            highlight: "口令一旦被还原，账号安全就取决于用户是否复用以及站点是否有多因素认证。",
            caption: "演示中，还原出的口令成功登录了账号，用户在其他站点复用口令进一步放大了风险。",
            risk: "数据泄露的影响会延伸到用户的其他账号，尤其是口令复用的场景。"
          },
          {
            title: "防御对比：慢哈希 + 唯一盐 + 现代 TLS",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的口令存储",
              "▶ 算法：Argon2id（慢哈希，参数可调）",
              "> 每个口令使用唯一随机盐",
              "> 相同的输入在数据库中产生不同结果",
              "✓ 登录时在服务端校验，密钥由密钥管理系统托管",
              "✓ 全站 HTTPS，日志脱敏"
            ),
            request: lines("POST /register", `{"user":"lin","password":"demo-pass"}`),
            response: lines("201 Created", "password_hash: <Argon2id + salt>", "TLS: enabled"),
            highlight: "慢哈希提高了离线猜测成本，唯一盐让预计算对照表失效。",
            caption: "修复后，每个口令都有独立盐并使用慢哈希，即使数据泄露，恢复成本也会显著提高。",
            risk: "防御生效：Argon2id/bcrypt + 唯一盐 + TLS + 密钥管理 + MFA + 日志脱敏。"
          }
        ]
      }
    },

    "authentication-failures": {
      id: "authentication-failures",
      name: "身份验证失效",
      en: "Authentication Failures",
      layer: "modern",
      category: "cryptography-and-identity",
      severity: "high",
      summary: "当登录没有速率限制、没有多因素认证、会话管理松散时，攻击者可以用泄露的口令组合或弱流程进入账户。",
      keywords: ["身份验证", "登录", "撞库", "MFA", "速率限制", "会话", "重置密码", "账号枚举"],
      principle: `身份验证确认用户的身份，但它的强度取决于整个流程：口令是否允许很弱的组合、是否检查已泄露口令、是否限制尝试次数、是否要求多因素认证、会话是否在登录后更新并正确过期。

常见的失效包括：没有登录限速、忘记密码流程可被枚举或重用、会话固定、退出后令牌仍有效、长期有效的“记住我”令牌、只在前端校验 MFA。攻击者常把在其他站点泄露的账号口令组合拿到这里尝试，这被称为撞库；复用口令的用户会成为最容易命中的目标。`,
      attackSteps: [
        "检查登录、注册、找回密码与 MFA 绑定流程，是否可以被批量尝试或绕过。",
        "用授权测试账号验证：错误次数是否受限、重置链接是否一次性且会过期、会话是否更新。",
        "在测试环境中模拟使用已泄露口令组合登录，不针对任何真实账号。",
        "检查退出登录和多设备登录后旧会话是否失效。",
        "验证修复：MFA、限速、泄露口令检测、安全会话与异常登录告警。"
      ],
      caseStudies: [
        {
          title: "「柚子树」账号撞库（虚构）",
          scene: "演示站点没有登录限速，也没有 MFA。测试环境用模拟的账号口令组合批量尝试，一小部分账号因为复用了弱口令而登录成功。",
          lesson: "撞库利用的是用户在其他站点泄露的凭据。限速、MFA 和泄露口令检测能显著降低成功率。"
        },
        {
          title: "永不失效的重置链接（虚构）",
          scene: "一个演示应用的重置密码链接可以被重复使用，而且没有过期时间。测试人员用同一个链接多次修改测试账号的密码，系统都没有拒绝。",
          lesson: "找回密码流程也是身份验证的一部分。令牌应一次性、短时有效，并在使用后立即失效。"
        }
      ],
      impact: "攻击者可能接管用户账号、读取隐私数据或执行敏感操作。管理员账号失陷时，影响会扩大到整个系统。撞库还可能造成大量账号同时受损。",
      defenses: [
        "为高价值账号与高风险操作启用多因素认证，并确保 MFA 在服务端校验。",
        "对登录与找回密码接口做速率限制、失败锁定与异常登录检测。",
        "检查注册和登录时使用的口令是否出现在已泄露口令库中，并阻止常见弱口令。",
        "登录成功后轮换会话 ID，退出、改密或权限变化后使旧会话失效。",
        "重置密码令牌应一次性、短时有效，并绑定当前请求的用户。",
        "提供登录历史与异常提醒，让用户能够发现并上报可疑活动。"
      ],
      demo: {
        title: "没有限速与 MFA，撞库为什么能成功",
        steps: [
          {
            title: "登录接口没有额外防护",
            scene: "终端 · 登录服务",
            terminal: lines(
              "$ POST /login",
              "> 用户名与口令校验",
              "▶ 失败 401 · 无明显速率限制",
              "! 未启用多因素认证",
              "! 未检查口令是否已泄露"
            ),
            request: lines("POST /login", `{"user":"student_demo","password":"wrong-demo"}`),
            response: lines("401 Unauthorized", `{"ok":false,"message":"用户名或口令错误"}`),
            highlight: "失败响应没有区分账号是否存在，这是好事；但接口允许无限次尝试。",
            caption: "普通登录流程可以正常工作，但缺少限速、泄露口令检测与 MFA。",
            risk: "攻击者可以反复尝试，并利用从其他站点泄露的账号口令组合。"
          },
          {
            title: "模拟撞库：大量组合被尝试",
            scene: "网络 · 登录接口",
            terminal: lines(
              "$ 登录接口统计（教学模拟）",
              "> 自动化尝试：多个虚构账号",
              "▶ 没有任何速率限制",
              "! 未启用 MFA",
              "> 大部分失败，但账号数量很多"
            ),
            request: "POST /login × 多个模拟请求（不针对真实账号）",
            response: lines("部分 200 OK", "大部分 401 Unauthorized", "无平台级告警"),
            highlight: "撞库不依赖漏洞利用，而是利用口令复用和大规模尝试。",
            caption: "攻击者在本地模拟环境中批量尝试了虚构账号的账号口令组合。",
            risk: "真实环境中，这类尝试会持续而分散，单看一次请求很难分辨异常。"
          },
          {
            title: "服务端变化：一组复用口令成功",
            scene: "终端 · 登录服务",
            terminal: lines(
              "$ 登录校验",
              "▶ 账号 student01：口令匹配成功",
              "! 该口令在其他站点发生过泄露（模拟）",
              "> 未触发 MFA，直接签发会话",
              "! 攻击者获得了有效会话"
            ),
            request: lines("POST /login", `{"user":"student01","password":"reused-demo"}`),
            response: lines("200 OK", "Set-Cookie: sid=attacker-demo-session; HttpOnly"),
            highlight: "口令正确、没有 MFA，服务端无法区分登录者是不是账号主人。",
            caption: "演示中有一个账号使用了已泄露的口令，且没有多因素认证。",
            risk: "一次成功登录就足以读取账号数据，或继续修改资料与权限。"
          },
          {
            title: "结果：账号被异常登录",
            scene: "浏览器 · 账号页",
            terminal: lines(
              "$ 会话活动",
              "▶ 新会话：attacker-demo-session",
              "! 登录成功，设备与常用设备不同",
              "> 用户没有收到异常提醒"
            ),
            request: "GET /account（使用攻击者会话）",
            response: lines("200 OK", "页面进入账号首页", "模拟账号资料可见"),
            highlight: "成功登录后，会话就是身份。之前的重重轻视，现在都变成了访问权限。",
            caption: "演示攻击者使用获得的会话进入了账号页面，用户对此毫不知情。",
            risk: "会话可能持续有效；如果没有异常检测，账号接管可能长时间不被发现。"
          },
          {
            title: "防御对比：MFA + 限速 + 泄露口令检测",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的登录流程",
              "▶ 登录失败次数过多，触发速率限制",
              "> 检测到口令已泄露，要求先修改口令",
              "! 新设备登录：要求完成 MFA",
              "✓ 未通过 MFA 的会话不会签发",
              "> 异常登录通知已发送给用户"
            ),
            request: lines("POST /login", `{"user":"student01","password":"reused-demo"}`),
            response: lines(
              "202 Accepted",
              `{"ok":false,"next":"mfa_required","message":"请完成多因素认证"}`
            ),
            highlight: "多道独立的校验叠加起来，单一口令泄露不再足以进入账号。",
            caption: "修复后，即使攻击者知道口令，也必须通过 MFA，并且大量尝试会被限制。",
            risk: "防御生效：MFA + 限速 + 泄露口令检测 + 会话轮换 + 异常登录告警。"
          }
        ]
      }
    },

    "improper-exception-handling": {
      id: "improper-exception-handling",
      name: "异常条件处理不当",
      en: "Improper Error & Exception Handling",
      layer: "modern",
      category: "cryptography-and-identity",
      severity: "medium",
      summary: "异常路径往往比正常路径更脆弱：报错可能泄露内部细节，失败的请求可能被“默认放行”，留下不一致状态。",
      keywords: ["异常", "错误处理", "失败关闭", "fail closed", "事务", "幂等", "堆栈", "超时"],
      principle: `开发者通常把注意力放在成功路径上，异常分支则容易写得草率：捕获所有异常后返回成功、把下游超时当作“没发生”、在错误页面直接展示堆栈、在失败后留下部分写入的数据。

这些问题可能造成两种后果：信息泄露（堆栈、路径、SQL、配置）和完整性破坏（失败却生效、重复扣款、权限检查被跳过）。可靠的异常处理要做到：失败时默认拒绝、事务要么全部完成要么全部回滚、错误信息对外最小化、细节写进内部日志，并为重试设计幂等。`,
      attackSteps: [
        "审视边界条件：空值、超长输入、并发、超时、磁盘满、第三方服务不可用。",
        "在授权环境触发受控错误，观察响应是否泄露堆栈、路径、SQL 或配置。",
        "检查异常分支是拒绝还是默认允许，失败后是否会留下不一致状态。",
        "用并发与重复提交验证事务完整性和幂等性（仅使用测试账号）。",
        "验证修复：统一错误页、失败关闭、事务回滚、幂等键与异常监控。"
      ],
      caseStudies: [
        {
          title: "「速达」支付超时（虚构）",
          scene: "演示订单服务调用支付网关时超时。异常处理代码捕获错误后返回成功，订单被标记为已支付并触发发货，但支付网关没有确认扣款。",
          lesson: "超时不是成功。涉及资金与库存的流程必须在失败时保持原状态，并通过查询或重试确认结果。"
        },
        {
          title: "报错页泄露堆栈（虚构）",
          scene: "一个演示接口在收到非法文件 ID 时直接返回框架堆栈，里面包含内部路径、依赖版本和数据库表名。测试人员没有继续利用，只记录了信息暴露。",
          lesson: "错误页面也是攻击面的信息来源。对外只返回通用错误标识，详细信息留存在受控日志中。"
        }
      ],
      impact: "可能导致业务状态不一致、重复发货或财务损失，也可能让权限检查在异常时被绕过。信息泄露则帮助攻击者了解内部结构，降低后续攻击成本。",
      defenses: [
        "异常处理默认拒绝：无法确认成功时，保持原状态并返回明确错误。",
        "使用事务保证一致性；对外部调用失败设计查询确认、重试与补偿流程。",
        "为关键写操作设计幂等键，避免重复提交造成多次扣款或重复发货。",
        "对外返回统一错误页和错误编号，不展示堆栈、SQL、内部路径与配置。",
        "把详细错误记录到服务端日志，并接入告警与异常趋势监控。",
        "测试异常路径：超时、部分失败、并发、重复提交与非法输入。"
      ],
      demo: {
        title: "支付超时之后，订单为什么变成了“已支付”",
        steps: [
          {
            title: "正常下单：订单进入待支付",
            scene: "浏览器 · 结算页",
            terminal: lines(
              "$ POST /orders",
              "> 商品：演示课程 · 数量 1",
              "▶ 创建订单 ORD-2001 · 状态：待支付",
              "✓ 201 Created"
            ),
            request: lines("POST /orders", `{"sku":"course-demo","qty":1}`),
            response: lines("201 Created", `{"order":"ORD-2001","status":"pending"}`),
            highlight: "正常流程中，订单先创建为待支付，再等待支付确认。",
            caption: "用户提交了一个演示订单，服务端把订单保存为“待支付”。",
            risk: "风险尚未出现，关键在于接下来支付失败时服务端如何处理。"
          },
          {
            title: "网络变化：支付网关超时",
            scene: "网络 · 支付链路",
            terminal: lines(
              "$ 调用支付网关（模拟）",
              "▶ 等待响应 … 超时（3000 ms）",
              "! 下游服务不可用",
              "> 订单服务不知道支付是否成功"
            ),
            request: "POST https://pay.example/charge（模拟）",
            response: "timeout after 3000 ms",
            highlight: "调用超时意味着结果未知，不能直接假设支付成功。",
            caption: "订单服务向模拟支付网关请求扣款，但在 3 秒内没有收到响应。",
            risk: "超时是一种“不确定状态”。任何默认成功的处理都可能造成账实不符。"
          },
          {
            title: "服务端变化：异常分支默认放行",
            scene: "终端 · 订单服务",
            terminal: lines(
              "$ 错误处理（错误示例）",
              "try { charge(); }",
              "catch (error) {",
              "▶   return { ok: true };  // 默认放行",
              "}",
              "! 超时被当作成功处理",
              "> 订单状态即将被更新为“已支付”"
            ),
            request: "订单 ORD-2001",
            response: "错误处理中…",
            highlight: "为了让用户“顺利下单”，代码捕获异常后返回了成功。",
            caption: "订单服务捕获了支付超时，却返回成功，继续更新订单状态。",
            risk: "这类 fail-open 的写法会让失败在业务层“消失”，但支付并没有真正完成。"
          },
          {
            title: "结果：未扣款，订单却已支付并发货",
            scene: "浏览器 · 订单详情",
            terminal: lines(
              "$ 订单服务",
              "▶ 支付状态：未确认",
              "> 订单状态：已支付（错误）",
              "! 自动发货已触发",
              "> 用户实际未扣款"
            ),
            request: "GET /orders/ORD-2001",
            response: lines(
              "200 OK",
              `{"order":"ORD-2001","status":"paid","notice":"模拟发货已触发"}`
            ),
            highlight: "异常被吞掉后，系统进入了一个自相矛盾的状态：没收到钱，却完成了交付。",
            caption: "演示订单显示“已支付”并开始发货，但支付网关始终没有确认扣款。",
            risk: "持续发生会造成收入损失和库存错乱；如果反向处理错误，也可能重复扣款。"
          },
          {
            title: "防御对比：失败关闭 + 事务 + 幂等",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的支付流程",
              "> 支付超时：结果未知",
              "▶ 订单保持“待支付”，不触发发货",
              "> 使用幂等键查询支付结果后再重试",
              "> 事务回滚，写入审计日志",
              "✓ 用户看到统一错误页与稍后重试提示"
            ),
            request: "POST /orders/ORD-2001/pay",
            response: lines(
              "503 Service Unavailable",
              `{"ok":false,"status":"pending","message":"支付结果待确认，请稍后重试","trace_id":"demo-trace-7"}`
            ),
            highlight: "失败时保持原状态，先确认结果，再决定是否继续；这比“默认成功”安全得多。",
            caption: "修复后，支付超时不会改变订单状态，系统会通过查询确认并允许安全重试。",
            risk: "防御生效：失败关闭 + 事务回滚 + 幂等键 + 统一错误页 + 异常告警。"
          }
        ]
      }
    },

    "ssti": {
      id: "ssti",
      name: "服务端模板注入",
      en: "Server-Side Template Injection (SSTI)",
      layer: "application",
      category: "injection",
      severity: "high",
      summary: "当用户输入被当作模板源码交给服务端模板引擎编译，输入里的表达式会在服务器上求值，而不只是被显示出来。",
      keywords: ["SSTI", "模板注入", "模板引擎", "表达式", "服务端", "渲染", "模板"],
      principle: `许多应用用模板引擎生成 HTML、邮件或 PDF，例如把“Hello {{ name }}”中的 name 替换成用户名。正常情况下，模板源码由开发者编写，用户数据只作为变量值传入。

如果应用把用户输入拼进模板源码，或者让用户上传、编辑模板，模板引擎就会把其中的表达式当作代码在服务端求值。与 XSS 在浏览器执行不同，SSTI 发生在服务器端，可能接触应用配置、上下文对象与敏感数据；因此“页面看起来正常”不代表风险只在浏览器里。`,
      attackSteps: [
        "找到会把用户输入放进模板源码的功能：邮件预览、主题模板、通知内容、报表标题等。",
        "先提交普通文本建立基线，再在授权靶场中提交一个最简单的表达式（例如 7*7），观察它是否被渲染成结果。",
        "如果表达式被求值，确认输入进入了模板编译链，而不是仅仅被当作变量值替换。",
        "只验证到“表达式可被求值”即可停止，不读取配置、不执行系统命令、不访问真实数据。",
        "验证修复：用户输入只作为变量传入，不允许编译用户提供的模板，并限制模板上下文。"
      ],
      caseStudies: [
        {
          title: "「云笺」邮件模板预览（虚构）",
          scene: "演示平台的“预览”功能把用户输入的模板片段直接拼进邮件正文模板。测试者在授权环境中输入了一个简单算术表达式，预览结果返回了计算结果，而不是原始文本。",
          lesson: "模板预览不能成为模板编译入口。用户输入应当作为变量值传入，而不是模板源码。"
        },
        {
          title: "工单标题里的模板片段（虚构）",
          scene: "一个通知服务用字符串拼接生成模板。工单标题中的表达式被再次渲染，导致演示环境里的内部备注变量出现在通知结果里。",
          lesson: "即使入口不叫“模板编辑器”，只要输入最终进入模板编译，就可能产生服务端模板注入。"
        }
      ],
      impact: "攻击者可能读取模板上下文中的敏感变量、影响应用配置，严重时在服务器上执行代码。由于求值发生在服务端，前端过滤与浏览器安全策略无法防护。",
      defenses: [
        "把模板视为代码、把用户输入视为数据；不要把用户输入拼接进模板源码。",
        "使用变量绑定和按上下文转义，不在模板中求值用户提供的表达式。",
        "若业务确实需要自定义模板，使用逻辑受限的模板语言，并在沙箱中渲染。",
        "只向模板传递必要数据，避免把配置、密钥或内部对象放进上下文。",
        "对模板预览、导入、编辑功能做身份认证与审计，禁止普通用户上传可执行模板。",
        "在代码评审与自动化测试中关注模板字符串拼接，以及不安全的编译与求值调用。"
      ],
      demo: {
        title: "“预览”为什么会算出 49",
        steps: [
          {
            title: "正常预览：只替换变量",
            scene: "浏览器 · 邮件模板预览",
            terminal: lines(
              "$ POST /preview",
              `> template = "Hello {{ name }}"`,
              `> name = "Lin"`,
              "▶ 模板引擎只替换变量值",
              "✓ Hello Lin"
            ),
            request: lines("POST /preview", `{"template":"Hello {{ name }}","name":"Lin"}`),
            response: lines("200 OK", `{"rendered":"Hello Lin"}`),
            highlight: "模板是固定的，用户输入只填入 name 这个变量。",
            caption: "用户预览一封问候邮件，模板引擎把 name 替换成 Lin。",
            risk: "此时输入只是数据，风险取决于用户能否影响模板源码本身。"
          },
          {
            title: "输入触发：表达式被放进模板",
            scene: "浏览器 · 邮件模板预览",
            terminal: lines(
              "$ 收到新的预览请求",
              `> template = "Hello {{ 7*7 }}"`,
              "▶ 用户输入成了模板源码的一部分",
              "! 模板引擎接下来会判断是否对它求值"
            ),
            request: lines("POST /preview", `{"template":"Hello {{ 7*7 }}"}`),
            response: "等待渲染…",
            highlight: "输入里的花括号表达式进入了模板编译链，而不再只是普通文字。",
            caption: "测试者在授权靶场里把预览内容改成了一个简单的算术表达式。",
            risk: "若表达式被模板引擎执行，输入就从“显示内容”变成了“服务端计算指令”。"
          },
          {
            title: "服务端变化：模板引擎解析表达式",
            scene: "终端 · 模板引擎",
            terminal: lines(
              "$ 教学代码（错误示例）",
              `template = "Hello " + userInput`,
              `▶ render("Hello {{ 7*7 }}")`,
              "! 模板引擎解析花括号中的表达式",
              "> 预期文本变成了服务端计算"
            ),
            request: "用户输入：Hello {{ 7*7 }}",
            response: "求值中…",
            highlight: "用户输入被当成模板源码，而不是模板变量。",
            caption: "服务端把用户输入拼进模板字符串，模板引擎开始解析其中的表达式。",
            risk: "这就是 SSTI 的核心：数据进入了模板代码的位置。"
          },
          {
            title: "结果：表达式在服务端求值",
            scene: "终端 · 渲染结果",
            terminal: lines(
              "$ 渲染完成",
              "▶ 表达式 7*7 已在服务端求值",
              "> 返回文本：Hello 49",
              "! 用户影响的是模板逻辑，不只是页面内容"
            ),
            request: lines("POST /preview", `{"template":"Hello {{ 7*7 }}"}`),
            response: lines("200 OK", `{"rendered":"Hello 49"}`),
            highlight: "页面出现了 49，说明服务端执行了输入中的表达式。",
            caption: "预览结果显示 Hello 49，原本应该原样显示的表达式被计算了。",
            risk: "在更完整的模板环境中，可访问的对象可能远不止算术运算，甚至会触及配置与敏感数据。"
          },
          {
            title: "防御对比：固定模板 + 变量绑定",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的渲染",
              `▶ 固定模板："Hello {{ name }}"`,
              `> 用户输入作为 name 的值："{{ 7*7 }}"`,
              "✓ 页面显示 Hello {{ 7*7 }}，表达式未执行",
              "> 模板上下文只包含 name 字段"
            ),
            request: lines("POST /preview", `{"name":"{{ 7*7 }}"}`),
            response: lines("200 OK", `{"rendered":"Hello {{ 7*7 }}"}`),
            highlight: "模板源码固定，表达式只作为变量值出现，模板引擎不会再次解析它。",
            caption: "修复后，用户输入只被当作字符串显示，模板不再编译用户提供的内容。",
            risk: "防御生效：模板与数据分离 + 上下文限制 + 禁止编译用户模板。"
          }
        ]
      }
    },

    "xxe": {
      id: "xxe",
      name: "XML 外部实体注入",
      en: "XML External Entity Injection (XXE)",
      layer: "application",
      category: "injection",
      severity: "high",
      summary: "当 XML 解析器允许外部实体，文档里的实体声明就可能被解析成本地文件、内部地址或其他资源，导入数据随之变成读取通道。",
      keywords: ["XXE", "XML", "外部实体", "DTD", "解析器", "实体", "导入", "文件读取"],
      principle: `XML 支持通过 DTD 声明实体，再用 &name; 在文档中引用。若解析器允许外部实体，实体的内容可以来自外部资源；在不安全的配置下，解析器会替文档读取本地文件或发起请求，而调用方可能完全没有意识到。

发票、配置、SOAP 消息和旧式报表仍经常使用 XML。只要解析器没有禁用 DTD 与外部实体，这类文档就可能影响解析行为。最直接的防线是移除不必要的 XML 支持、关闭 DTD 与外部实体解析，并限制解析器进程能接触的文件与网络资源。`,
      attackSteps: [
        "识别接收 XML 的接口：文件导入、SOAP、配置上传、第三方回调等。",
        "在授权靶场先提交一份只含普通字段的 XML，确认基线功能。",
        "在测试文档中加入一个无副作用的外部实体声明（使用虚构 demo:// 地址），观察它是否被解析或触发访问。",
        "只验证实体解析是否启用，不读取真实文件、不请求真实内网地址。",
        "验证修复：禁用 DTD 与外部实体，使用安全解析器配置，并优先迁移到 JSON。"
      ],
      caseStudies: [
        {
          title: "「云杉采购」发票导入（虚构）",
          scene: "演示采购系统接收 XML 发票。测试者在授权环境中发现解析器允许 DTD，一个外部实体被展开成演示内部备注，而请求本身并没有包含这段备注。",
          lesson: "导入接口的 XML 解析器必须使用安全配置；关闭外部实体比事后过滤字符串可靠。"
        },
        {
          title: "旧版报表解析器（虚构）",
          scene: "一个报表服务依赖旧版 XML 库，默认启用了外部实体。安全评审发现后，团队将输入迁移为 JSON，并在仍保留的 XML 入口上显式禁用了 DTD。",
          lesson: "减少不需要的格式支持，是缩小攻击面的有效方式。"
        }
      ],
      impact: "可能读取服务器上的文件、访问内网资源，或造成拒绝服务。XML 解析常发生在导入与集成场景，影响可能沿着数据流传播到多个系统。",
      defenses: [
        "不需要 XML 时优先使用 JSON 等更简单的数据格式。",
        "关闭 DTD 与外部实体解析，并确认解析库的默认安全配置。",
        "升级 XML 解析库与相关依赖，升级后回归测试外部实体是否仍被禁用。",
        "限制解析器进程的文件与网络权限，降低被利用后的影响范围。",
        "对 XML 输入设置大小、嵌套深度与实体展开限制。",
        "为导入接口增加身份认证、来源校验与操作审计。"
      ],
      demo: {
        title: "一份 XML 导入，为什么会带出文件之外的数据",
        steps: [
          {
            title: "正常导入：只有普通字段",
            scene: "浏览器 · XML 导入",
            terminal: lines(
              "$ POST /import",
              "> Content-Type: application/xml",
              "▶ 解析普通 XML 字段",
              "✓ 200 OK · 昵称 Lin"
            ),
            request: lines("POST /import", "<profile><name>Lin</name><role>member</role></profile>"),
            response: lines("200 OK", `{"ok":true,"name":"Lin"}`),
            highlight: "普通的 XML 字段被正常读取，文档没有 DTD 或实体声明。",
            caption: "用户导入了一份只包含昵称和角色的演示 XML。",
            risk: "此时没有外部实体，风险取决于解析器是否允许 DTD。"
          },
          {
            title: "输入触发：文档带有外部实体声明",
            scene: "浏览器 · XML 导入",
            terminal: lines(
              "$ 收到 XML 文档",
              "> 检测到 DOCTYPE 与实体声明",
              `> 实体 "demo" 指向 demo://notice`,
              "▶ 实体声明进入解析流程",
              "! 解析器尚未确认是否允许外部实体"
            ),
            request: lines(
              "POST /import",
              `<!DOCTYPE profile [<!ENTITY demo SYSTEM "demo://notice">]>`,
              "<profile><name>&demo;</name></profile>"
            ),
            response: "解析中…",
            highlight: "实体声明试图让解析器从文档之外取得 &demo; 的内容。",
            caption: "测试者在授权靶场中加入了一个只指向虚构 demo:// 地址的外部实体。",
            risk: "如果解析器启用了外部实体，它就会替文档去访问这个地址。"
          },
          {
            title: "服务端变化：解析器开启外部实体",
            scene: "终端 · XML 解析器",
            terminal: lines(
              "$ 解析器配置",
              "> DTD 处理：已启用",
              "> 外部实体：已启用",
              `▶ 尝试解析实体 SYSTEM "demo://notice"`,
              "! 文档中的声明被当作解析指令",
              "> 实体内容将被填入 name 字段"
            ),
            request: "解析 XML 文档（含 DOCTYPE 与外部实体）",
            response: "解析中…",
            highlight: "解析器不仅读取字段，还开始处理文档声明的外部资源。",
            caption: "服务端使用的 XML 解析器允许 DTD 与外部实体，开始展开 &demo;。",
            risk: "外部实体可能指向本地文件、内部服务或其他解析器可访问的资源。"
          },
          {
            title: "结果：响应出现文档之外的数据",
            scene: "终端 · XML 解析器",
            terminal: lines(
              "$ 实体展开完成",
              "▶ name = “内部演示备注（占位内容）”",
              "! 响应中出现了请求没有上传的备注",
              "> 数据来自实体解析，而不是 XML 字段本身"
            ),
            request: "解析 XML 文档（含 DOCTYPE 与外部实体）",
            response: lines(
              "200 OK",
              `{"ok":true,"name":"内部演示备注（占位内容）","source":"demo://notice"}`
            ),
            highlight: "实体被解析后，文档之外的数据进入了业务响应。",
            caption: "导入结果里出现了演示备注，证明解析器执行了外部实体声明。",
            risk: "若实体指向真实文件或内部地址，可能泄露配置、源码或内网信息。"
          },
          {
            title: "防御对比：禁用 DTD 与外部实体",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的解析器",
              "> DTD：禁用",
              "> 外部实体：禁用",
              "▶ 文档包含 DOCTYPE，直接拒绝",
              "✗ 返回 400：不支持 DTD"
            ),
            request: lines(
              "POST /import",
              `<!DOCTYPE profile [<!ENTITY demo SYSTEM "demo://notice">]>`,
              "<profile><name>&demo;</name></profile>"
            ),
            response: lines("400 Bad Request", `{"ok":false,"message":"不支持包含 DTD 的 XML 文档"}`),
            highlight: "解析器在展开实体之前就拒绝 DTD，外部资源不会被访问。",
            caption: "修复后，同样的文档被安全拒绝，实体声明没有机会生效。",
            risk: "防御生效：关闭 DTD 与外部实体 + 安全解析器配置 + 限制进程权限。"
          }
        ]
      }
    },

    "path-traversal": {
      id: "path-traversal",
      name: "路径遍历",
      en: "Path Traversal",
      layer: "application",
      category: "file-handling",
      severity: "high",
      summary: "下载接口把用户提供的文件名拼进服务器路径，输入 ../ 就能跳出预定目录，读取本不该被访问的文件。",
      keywords: ["路径遍历", "目录穿越", "../", "文件下载", "路径", "规范化", "基础目录"],
      principle: `文件下载、图片读取、日志预览等功能，常需要根据标识在服务器上找到文件。如果代码把用户输入直接拼进路径，输入里的相对路径段或绝对路径就可能让结果跳到基础目录之外。

只过滤 "../" 往往不够：URL 编码、多重编码、符号链接和不同操作系统的路径规则都可能绕过简单替换。更稳妥的设计是让用户只提交不透明的文件 ID，由服务端映射到具体文件；读取前再做路径规范化与目录边界校验。`,
      attackSteps: [
        "找到带文件名或路径参数的功能：附件下载、图片读取、日志预览、模板加载等。",
        "在授权靶场中提交正常文件名，记录响应与目录位置作为基线。",
        "用相对路径字符观察是否能够离开预期目录，只访问靶场提供的占位文件。",
        "不做目录枚举、不下载系统或他人文件，记录最小证据后停止。",
        "验证修复：文件 ID 映射、路径规范化、目录边界检查与权限限制。"
      ],
      caseStudies: [
        {
          title: "「木棉图库」原图下载（虚构）",
          scene: "下载接口直接拼接文件名。在授权靶场中，测试者用相对路径让请求读到了相邻目录的演示备注；该备注本不在图片目录中。",
          lesson: "用户提供的文件名不能直接变成物理路径。文件 ID 映射与边界校验必须由服务端完成。"
        },
        {
          title: "报表导出文件名（虚构）",
          scene: "导出路径由日期与文件名拼接。文件名里的相对路径让导出器读取了错误目录中的模板，导出结果出现意外内容。",
          lesson: "下载、上传、导入、导出都可能存在路径问题，需要一致的路径处理策略。"
        }
      ],
      impact: "可能读取服务器配置文件、源代码或其他用户的文件，严重时为后续入侵提供信息。如果服务还允许写入或解压，影响会进一步扩大。",
      defenses: [
        "使用文件 ID 到物理路径的服务端映射，不直接接受文件名或相对路径。",
        "对路径做规范化后验证其仍位于允许的基础目录内，并校验最终真实路径。",
        "拒绝绝对路径、路径分隔符与多种编码形式的遍历序列，使用严格允许列表。",
        "运行文件服务的进程使用最低权限，并以只读方式挂载非必要目录。",
        "对下载频率与异常路径做监控和告警。",
        "对上传、解压、重命名等同样可能影响路径的功能做一致防护。"
      ],
      demo: {
        title: "文件名里的 ../，为什么能离开下载目录",
        steps: [
          {
            title: "正常下载：文件位于基础目录内",
            scene: "浏览器 · 附件下载",
            terminal: lines(
              "$ GET /files?file=welcome.txt",
              "> 基础目录：/srv/demo/files",
              "▶ 拼接后的路径在基础目录内",
              "✓ 返回 welcome.txt"
            ),
            request: "GET /files?file=welcome.txt",
            response: lines("200 OK", "welcome.txt 的内容（演示）"),
            highlight: "正常文件名会被拼到基础目录之后，访问范围仍在预期之内。",
            caption: "用户下载了一个普通的欢迎文件，服务端从基础目录中读取它。",
            risk: "此时路径没有离开基础目录，风险取决于服务端是否限制输入。"
          },
          {
            title: "输入触发：文件名中出现相对路径段",
            scene: "浏览器 · 附件下载",
            terminal: lines(
              "$ 收到下载请求",
              "> file = ../private/notice.txt",
              "▶ 输入中包含相对路径段",
              "! 服务端尚未检查规范化后的位置"
            ),
            request: "GET /files?file=../private/notice.txt",
            response: "读取中…",
            highlight: "文件名参数不再是一个单纯的文件名，而是带有目录跳转语义的路径。",
            caption: "测试者在授权靶场里把下载参数改成了带 ../ 的相对路径。",
            risk: "如果路径被直接拼接，最终位置可能越过基础目录。"
          },
          {
            title: "服务端变化：直接拼接并规范化",
            scene: "终端 · 下载服务",
            terminal: lines(
              "$ 教学代码（错误示例）",
              `path = BASE_DIR + "/" + file`,
              "▶ 拼接：/srv/demo/files/../private/notice.txt",
              "! 规范化后离开基础目录",
              "> 目标：/srv/demo/private/notice.txt"
            ),
            request: "GET /files?file=../private/notice.txt",
            response: "读取中…",
            highlight: "../ 让路径从文件目录回退到了上一级，再进入私有目录。",
            caption: "服务端把文件名直接拼到基础目录，得到的路径已经离开预期范围。",
            risk: "这类问题不只是“文件名写错”，而是用户控制了物理路径。"
          },
          {
            title: "结果：读到基础目录之外的文件",
            scene: "终端 · 下载服务",
            terminal: lines(
              "$ 文件读取",
              "▶ 读取到基础目录之外的文件",
              "! 返回了演示私有备注（占位内容）",
              "> 用户没有浏览目录，也没有枚举文件名"
            ),
            request: "GET /files?file=../private/notice.txt",
            response: lines("200 OK", "演示私有备注：这是一份占位内容。"),
            highlight: "基础目录的边界被绕过，响应带回了不属于下载范围的文件。",
            caption: "演示请求成功读到了相邻私有目录中的占位备注。",
            risk: "真实环境中可能暴露配置、密钥、源代码或其他用户文件。"
          },
          {
            title: "防御对比：文件 ID + 目录边界校验",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的下载",
              "> 用户只提交文件 ID",
              "▶ 服务端映射并验证路径位于基础目录",
              "✗ 请求包含路径段，返回 400",
              "✓ 不允许用户控制物理路径"
            ),
            request: "GET /files?file=../private/notice.txt",
            response: lines("400 Bad Request", `{"ok":false,"message":"文件标识不合法"}`),
            highlight: "修复后用户无法指定物理路径；即使路径参数被保留，也会在边界校验处失败。",
            caption: "修复后，带路径段的请求被拒绝，下载只能通过服务端批准的文件映射完成。",
            risk: "防御生效：不透明文件 ID + 规范化 + 基础目录边界校验 + 最小权限。"
          }
        ]
      }
    },

    "file-upload": {
      id: "file-upload",
      name: "文件上传漏洞",
      en: "Unrestricted File Upload",
      layer: "application",
      category: "file-handling",
      severity: "high",
      summary: "上传接口只相信扩展名或客户端声明的类型，就把文件放进可公开访问的目录；上传内容可能被当作页面或程序执行。",
      keywords: ["文件上传", "上传", "扩展名", "MIME", "内容检测", "不可执行", "对象存储", "文件类型"],
      principle: `头像、简历、附件和导入文件都需要服务上传。如果服务端只相信文件名或客户端发来的 Content-Type，攻击者可以伪造这些元数据；若上传目录又能被 Web 服务器解析执行，文件就可能从“数据”变成“代码”。

风险不只来自可执行脚本：HTML、SVG 等文件可能触发存储型 XSS，压缩包可能带来解压路径问题，公开目录中的敏感文件也可能被直接下载。上传安全要同时控制文件类型、实际内容、存放位置、访问方式和执行权限。`,
      attackSteps: [
        "识别上传入口：头像、简历、图片、附件、导入文件，观察上传文件的访问方式。",
        "在授权靶场比较正常文件与不允许的类型，判断校验发生在浏览器还是服务端。",
        "检查上传后的响应：文件名是否可预测、是否位于可公开访问路径、是否返回了正确的 Content-Type。",
        "只用无害的占位内容验证处理方式，不放置真实可执行程序，不访问生产目录。",
        "验证修复：类型白名单、内容魔数校验、随机重命名、隔离存储、禁止执行与访问控制。"
      ],
      caseStudies: [
        {
          title: "「青禾招聘」简历上传（虚构）",
          scene: "招聘演示站的上传接口只检查扩展名，并把文件保存在 Web 可访问目录。测试者在靶场中上传了一个无害占位文件，确认公开路径能够直接访问它；上线前团队改写为对象存储加签名下载。",
          lesson: "上传目录的访问方式与执行权限，和类型校验同样重要。文件能被访问，不等于它应当被执行。"
        },
        {
          title: "「云盘」头像上传（虚构）",
          scene: "头像接口接受 SVG 且没有清洗内容。一个带模拟脚本的 SVG 在上传后正常显示，访问头像的页面触发了存储型 XSS。",
          lesson: "看起来像图片的格式也可能包含可执行内容。SVG、HTML 等富内容需要白名单清洗或禁用。"
        }
      ],
      impact: "可能导致服务器被植入可执行内容、网站被篡改，或借助 SVG、HTML 触发存储型 XSS。如果上传目录可写且可执行，攻击者还可能获得服务器权限。",
      defenses: [
        "在服务端用扩展名、MIME 类型与文件内容（魔数）做多重校验，以允许列表为基础。",
        "上传后随机重命名并移除原始路径信息，避免可预测文件名与解析歧义。",
        "把文件保存在独立存储或 Web 根目录之外，通过受控接口下载或展示。",
        "上传目录不解析脚本；静态资源响应设置正确的 Content-Type 与 Content-Disposition。",
        "对图片进行重新编码或缩放，对 SVG、HTML 等富内容做白名单清洗或禁止上传。",
        "限制文件大小、数量与存储配额，并对上传行为做审计与恶意文件扫描。"
      ],
      demo: {
        title: "只检查“看起来像图片”，为什么会导致内容越界",
        steps: [
          {
            title: "正常上传：头像图片",
            scene: "浏览器 · 头像上传",
            terminal: lines(
              "$ POST /upload",
              "> filename: avatar.png",
              "> Content-Type: image/png",
              "▶ 扩展名在允许列表内",
              "✓ 已保存到 /uploads/avatars/"
            ),
            request: lines("POST /upload", "filename=avatar.png", "Content-Type: image/png"),
            response: lines("201 Created", `{"ok":true,"path":"/uploads/avatars/a1b2.png"}`),
            highlight: "正常场景下，头像文件通过扩展名检查并保存到图片目录。",
            caption: "用户上传了一张 PNG 头像，服务端将它保存到公开的上传目录。",
            risk: "上传目录可以公开访问，但仍需确认它是否会解析非图片内容。"
          },
          {
            title: "输入触发：HTML 文件伪装成图片类型",
            scene: "浏览器 · 附件上传",
            terminal: lines(
              "$ POST /upload",
              "> filename: notice.html",
              "> Content-Type: image/png（客户端声明）",
              "▶ 服务端只检查了声明类型",
              "! 原始文件名仍保留 .html"
            ),
            request: lines("POST /upload", "filename=notice.html", "Content-Type: image/png"),
            response: "上传处理中…",
            highlight: "文件名叫 .html，但客户端在请求里声明它是 image/png。",
            caption: "测试者在授权靶场中提交了一个 HTML 文件，却把声明的类型写成了图片。",
            risk: "如果服务端只信任声明类型和前端校验，文件就会被当作图片接收。"
          },
          {
            title: "服务端变化：未检查真实内容与访问方式",
            scene: "终端 · 上传服务",
            terminal: lines(
              "$ 教学代码（错误示例）",
              `if (file.type === "image/png") accept(file)`,
              "▶ 原文保存到 Web 可访问目录",
              "! 没有检查内容魔数、扩展名与执行权限",
              "> 访问路径：/uploads/notice.html"
            ),
            request: lines("POST /upload", "filename=notice.html", "Content-Type: image/png"),
            response: "保存中…",
            highlight: "服务端接受了声明类型，把 HTML 原文保留到了可公开访问目录。",
            caption: "上传服务没有检查文件内容，也没有把存储与解析隔离。",
            risk: "上传内容一旦以页面形式被访问，就可能获得浏览器渲染上下文。"
          },
          {
            title: "结果：上传文件以页面形式被访问",
            scene: "浏览器 · 上传文件访问",
            terminal: lines(
              "$ GET /uploads/notice.html",
              "▶ 浏览器把上传文件当作 HTML 文档",
              "! 上传内容获得页面渲染上下文（模拟）",
              "> 演示页面显示：Uploaded demo content"
            ),
            request: "GET /uploads/notice.html",
            response: lines("200 OK", "Content-Type: text/html", "Uploaded demo content（模拟）"),
            highlight: "文件从存储对象变成了可被浏览器解释的页面。",
            caption: "用户访问上传文件时，浏览器按 HTML 文档加载了它。",
            risk: "真实场景中，HTML 或 SVG 中的脚本可能造成存储型 XSS；若目录可执行脚本，后果会更严重。"
          },
          {
            title: "防御对比：类型白名单 + 内容校验 + 隔离存储",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的上传",
              "> 允许类型：image/png、image/jpeg",
              "▶ 校验魔数、随机重命名、图片重新编码",
              "✗ HTML 内容冒充 PNG，被拒绝",
              "✓ 文件存入不可执行的对象存储，通过签名地址访问"
            ),
            request: lines("POST /upload", "filename=notice.html", "Content-Type: image/png"),
            response: lines("400 Bad Request", `{"ok":false,"message":"文件内容与允许的图片类型不匹配"}`),
            highlight: "内容与声明不一致时，请求在进入存储前就被拒绝。",
            caption: "修复后，伪装成 PNG 的 HTML 文件无法上传，图片与页面访问被隔离。",
            risk: "防御生效：类型白名单 + 魔数校验 + 随机命名 + 隔离存储 + 不可执行。"
          }
        ]
      }
    },

    "clickjacking": {
      id: "clickjacking",
      name: "点击劫持",
      en: "Clickjacking",
      layer: "application",
      category: "interaction-and-business-logic",
      severity: "medium",
      summary: "目标页面被藏进透明 iframe，再盖上一个无害按钮；用户以为自己在“领取奖励”，实际点中的是另一个页面里的敏感操作。",
      keywords: ["点击劫持", "Clickjacking", "iframe", "X-Frame-Options", "CSP", "frame-ancestors", "界面伪装"],
      principle: `点击劫持是一种界面伪装（UI redress）攻击。攻击者把目标站点嵌入 iframe，通过透明、裁剪、覆盖或伪装，让用户看到的按钮与实际点击的位置不一致。用户仍然在真实浏览器里操作，但点击的是攻击者安排好的目标页面元素。

它通常依赖三个条件：受害者已登录目标站点、目标页面允许被第三方站点嵌入、敏感操作没有额外的意图确认。只要页面缺少合适的框架限制，用户的一次普通点击就可能变成授权、转账或修改设置。防御不能只靠前端脚本，而要在响应头、Cookie 策略和关键操作确认上共同完成。`,
      attackSteps: [
        "识别敏感页面：授权、转账、修改设置、删除数据等，并观察它们是否允许被第三方站点嵌入。",
        "在授权靶场中检查响应头是否包含 X-Frame-Options 或 CSP frame-ancestors。",
        "用测试账号确认页面被嵌入时仍能完成状态变更，并判断用户是否容易被界面误导。",
        "不制作面向公众的钓鱼页面，不使用真实用户做点击测试。",
        "验证修复：frame-ancestors、X-Frame-Options、SameSite 与关键操作的二次确认。"
      ],
      caseStudies: [
        {
          title: "「晴空银行」的确认按钮（虚构）",
          scene: "演示银行的敏感页面没有设置框架限制。测试者在授权靶场中用一个教学页面嵌入银行页面，并把透明 iframe 覆盖在“领取奖励”按钮下。测试账号点击奖励时，实际触发了“确认授权”。",
          lesson: "用户点击了真实按钮，却表达了错误意图。敏感页面需要框架限制，关键操作还需要确认。"
        },
        {
          title: "点赞按钮下面的删除操作（虚构）",
          scene: "一个演示应用把删除按钮叠在“点赞”按钮上，页面没有检查嵌入来源。安全评审时，测试账号在不知情的情况下触发了删除。",
          lesson: "界面伪装不一定需要复杂技术。只要页面可被嵌入，按钮位置就可能被第三方控制。"
        }
      ],
      impact: "用户可能在不知情的情况下授权第三方、修改设置、删除数据或完成交易。由于操作发生在正常浏览器与真实站点中，用户很难从地址栏或页面外观判断异常。",
      defenses: [
        "对敏感页面设置 X-Frame-Options: DENY 或 SAMEORIGIN。",
        "使用 CSP 的 frame-ancestors 指令限制可嵌入的站点，优先级高于浏览器扩展兼容方案。",
        "为会话 Cookie 设置 SameSite=Lax 或 Strict，降低跨站请求被利用的概率。",
        "对授权、转账、删除等关键操作要求明确的用户确认，必要时重新输入密码或通过 MFA。",
        "不要只依赖 JavaScript 的 frame-busting；攻击者可以阻止或绕过这类脚本。",
        "在界面设计中明确操作对象与后果，并对嵌入场景进行安全测试。"
      ],
      demo: {
        title: "“领取奖励”的点击，为什么变成了“确认授权”",
        steps: [
          {
            title: "用户已登录演示银行",
            scene: "浏览器 · 演示银行",
            terminal: lines(
              "$ POST /login",
              "> 登录成功",
              "▶ 会话 Cookie 已建立",
              "✓ 用户保持登录状态"
            ),
            request: lines("POST /login", `{"user":"student_demo","password":"••••••"}`),
            response: lines("200 OK", "Set-Cookie: sid=demo-session; HttpOnly; SameSite=Lax"),
            highlight: "用户已登录，浏览器保存了银行站点的会话 Cookie。",
            caption: "用户先登录了演示银行，然后继续浏览其他页面。",
            risk: "敏感页面如果在登录状态下允许被嵌入，就可能被第三方安排点击位置。"
          },
          {
            title: "第三方页面藏入透明 iframe",
            scene: "浏览器 · 活动页面",
            terminal: lines(
              "$ GET /activity/demo.html",
              "▶ 页面嵌入 https://bank.example/confirm",
              "> iframe 设为透明，覆盖在“领取奖励”按钮上",
              "! 用户看到的只有奖励按钮"
            ),
            request: "GET /activity/demo.html",
            response: "200 OK · 模拟活动页面",
            highlight: "一个不可见的银行页面，被叠在了用户看到的按钮下面。",
            caption: "教学页面打开后，演示银行页面被放进了透明 iframe，位置正好对应“领取奖励”。",
            risk: "用户看到的界面与真实点击目标不一致，这就是点击劫持的伪装核心。"
          },
          {
            title: "点击落在隐藏页面的敏感按钮上",
            scene: "浏览器 · 活动页面",
            terminal: lines(
              "$ 用户点击“领取奖励”",
              "▶ 点击实际落在隐藏 iframe 的“确认授权”按钮",
              "> 浏览器向 bank.example 发出 POST",
              "! 会话 Cookie 自动附带"
            ),
            request: lines("POST /confirm", "Cookie: sid=demo-session", "scope=DEMO_APP&action=authorize"),
            response: "等待银行处理…",
            highlight: "用户以为自己在领取奖励，浏览器发出的却是银行页面的授权请求。",
            caption: "点击穿过了视觉上的奖励按钮，触发了隐藏的授权操作。",
            risk: "真实场景中，被触发操作可能是转账、改邮箱、删除账号或授权第三方应用。"
          },
          {
            title: "结果：银行按有效会话完成授权",
            scene: "终端 · 银行服务",
            terminal: lines(
              "$ 请求校验",
              "> 会话有效：demo-user ✓",
              "> 用户意图：由页面点击产生",
              "▶ 执行“确认授权”",
              "! 用户以为自己在领取奖励"
            ),
            request: lines("POST /confirm", "Cookie: sid=demo-session", "scope=DEMO_APP&action=authorize"),
            response: lines("200 OK", `{"ok":true,"message":"已授权 DEMO_APP（演示）"}`),
            highlight: "从服务端看，请求来自已登录用户，所以它按“用户确认”处理。",
            caption: "演示银行收到有效会话下的授权请求并完成了操作，而用户并不知道自己授权了什么。",
            risk: "点击劫持利用的是用户意图与界面呈现之间的错位，而不是窃取密码。"
          },
          {
            title: "防御对比：禁止嵌入 + 二次确认",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的银行响应",
              "▶ X-Frame-Options: DENY",
              `> Content-Security-Policy: frame-ancestors 'none'`,
              "✓ 第三方页面无法嵌入敏感页面",
              "✓ 关键操作要求重新确认"
            ),
            request: "GET /confirm",
            response: lines(
              "200 OK",
              "X-Frame-Options: DENY",
              `Content-Security-Policy: frame-ancestors 'none'`,
              "页面不允许被第三方嵌入"
            ),
            highlight: "浏览器在页面渲染前拒绝嵌入，隐藏的点击目标不再存在。",
            caption: "修复后，银行页面不能被第三方站点框入，关键操作还会要求重新确认。",
            risk: "防御生效：frame-ancestors + X-Frame-Options + SameSite + 关键操作二次确认。"
          }
        ]
      }
    },

    "business-logic": {
      id: "business-logic",
      name: "业务逻辑漏洞",
      en: "Business Logic Flaws",
      layer: "application",
      category: "interaction-and-business-logic",
      severity: "high",
      summary: "每个字段看起来都合法，但流程规则没有被服务端强制校验；改数量、重复用券或跳过步骤，就能让系统做出不该做的决定。",
      keywords: ["业务逻辑", "流程绕过", "负数", "价格篡改", "优惠券", "规则校验", "幂等", "风控"],
      principle: `业务逻辑漏洞来自对流程的错误假设：用户会按页面设定的顺序操作、数量是正数、价格来自可信目录、优惠券只能用一次、支付成功才会发货。攻击者不一定需要特殊字符，只需要找到某个规则只在前端提示、而服务端没有验证的地方。

客户端传来的价格、数量、状态或角色字段都可能被修改；跳过步骤、重复提交、组合多个看似合法的操作，也可能让结果偏离设计。防御的核心是把业务不变量放在服务端，让每一步的状态转换都经过校验，并对资金、库存、优惠等资源使用幂等与风控。`,
      attackSteps: [
        "绘制正常流程：选购、优惠、下单、支付、发货，标出每一步由谁校验、状态由谁维护。",
        "在授权靶场测试边界值：负数、零、超大数量、重复提交、跳过步骤、修改客户端字段。",
        "比较服务端响应，判断规则是仅在前端提示，还是由服务端强制执行。",
        "只使用演示账号、演示积分与演示库存，不造成真实资金或库存变化。",
        "验证修复：服务端重新计算、状态机校验、幂等键与应用层风控。"
      ],
      caseStudies: [
        {
          title: "「拾光」负数数量结算（虚构）",
          scene: "演示商城允许用户把数量改成 -1。服务端只检查字段是数字，于是算出负总价，并把负金额当成应付款，账户反而入账了演示积分。",
          lesson: "业务规则必须由服务端验证。类型正确不代表值在业务上合法。"
        },
        {
          title: "优惠券无限叠加（虚构）",
          scene: "演示结算接口允许重复使用同一优惠码，没有检查使用次数与用户绑定。订单金额被反复减免，直到触发演示环境的最低金额保护。",
          lesson: "优惠券、积分与库存都有状态。唯一约束、幂等和规则校验需要一起设计。"
        }
      ],
      impact: "可能造成资金损失、库存错乱、优惠滥用、越权访问或流程被绕过。业务逻辑错误往往无法被通用扫描器发现，需要结合具体业务流程做安全测试。",
      defenses: [
        "在服务端强制业务不变量：数量范围、价格来源、总额计算与合法状态转换。",
        "价格、折扣与运费从可信数据源计算，不信任客户端传来的金额。",
        "使用明确的状态机，禁止跳过必要步骤，例如未支付就进入发货。",
        "对优惠券、积分、库存等资源使用唯一约束与幂等键。",
        "对高风险操作增加频率限制、风控评分与人工复核阈值。",
        "把业务流程用例纳入安全测试与代码评审，而不是只测试正常路径。"
      ],
      demo: {
        title: "数量写成 -1，结算为什么会给账户加积分",
        steps: [
          {
            title: "正常结算：1 件课程 90 积分",
            scene: "浏览器 · 结算页",
            terminal: lines(
              "$ POST /checkout",
              "> qty = 1 · price = 100 · coupon = SAVE10",
              "▶ 服务端计算：100 × 1 - 10",
              "✓ 总价：90 演示积分"
            ),
            request: lines(
              "POST /checkout",
              `{"sku":"demo-course","qty":1,"price":100,"coupon":"SAVE10"}`
            ),
            response: lines("200 OK", `{"order":"ORD-3001","total":90}`),
            highlight: "正常流程下，总价由数量、单价和优惠共同计算。",
            caption: "用户购买一门演示课程，结算页显示数量 1、优惠 10、总价 90。",
            risk: "如果数量、价格或优惠都由客户端决定，下一步就值得关注服务端如何校验。"
          },
          {
            title: "输入触发：数量被改为负数",
            scene: "浏览器 · 结算页",
            terminal: lines(
              "$ 收到结算请求",
              "> qty = -1",
              "> price = 100 · coupon = SAVE10",
              "▶ 服务端只校验了字段类型",
              "! 没有校验数量必须大于 0"
            ),
            request: lines(
              "POST /checkout",
              `{"sku":"demo-course","qty":-1,"price":100,"coupon":"SAVE10"}`
            ),
            response: "计算中…",
            highlight: "字段类型仍然是数字，但数量已经违反了业务规则。",
            caption: "测试者在授权靶场中把结算请求里的数量从 1 改成了 -1。",
            risk: "类型检查不会发现负数量；只有业务规则检查才能拦住它。"
          },
          {
            title: "服务端变化：负总价被当成应付款",
            scene: "终端 · 订单服务",
            terminal: lines(
              "$ 教学代码（错误示例）",
              "total = request.qty * request.price - discount",
              "▶ 总价 = (-1 × 100) - 10 = -110",
              "! 负总价没有被拒绝",
              "> 系统准备把负金额记入账户返还"
            ),
            request: lines("POST /checkout", "qty=-1 · price=100 · coupon=SAVE10"),
            response: "计算中…",
            highlight: "服务端算出负数后没有拒绝，还把负值当成应付款处理。",
            caption: "订单服务按公式计算出了 -110，却继续走完了结算流程。",
            risk: "当计算结果违反“总价必须大于 0”等不变量时，流程应当失败关闭。"
          },
          {
            title: "结果：订单成功，账户获得演示积分",
            scene: "终端 · 订单服务",
            terminal: lines(
              "$ 订单与支付",
              "▶ 总价 -110 写入订单",
              "! 负金额被当成应付款",
              "! 系统向账户记入 110 演示积分返还",
              "> 请求成功，页面没有报错"
            ),
            request: lines("POST /checkout", "qty=-1 · price=100 · coupon=SAVE10"),
            response: lines(
              "200 OK",
              `{"order":"ORD-3002","total":-110,"reward_points":110}`
            ),
            highlight: "错误数据通过了整个流程，正常页面还显示“下单成功”。",
            caption: "演示订单以负总价创建成功，账户反而多了 110 个演示积分。",
            risk: "在真实系统中，这可能对应错误退款、重复积分、库存错乱或直接资金损失。"
          },
          {
            title: "防御对比：服务端校验业务不变量",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的结算",
              "▶ 校验 qty ≥ 1",
              "▶ 价格从商品目录读取，忽略客户端 price",
              "✗ qty=-1 被拒绝",
              "✓ 服务端重新计算总额并检查幂等键"
            ),
            request: lines(
              "POST /checkout",
              `{"sku":"demo-course","qty":-1,"price":100,"coupon":"SAVE10"}`
            ),
            response: lines("400 Bad Request", `{"ok":false,"message":"数量必须为正整数"}`),
            highlight: "非法数量在计算前被拒绝；价格也不再取自客户端。",
            caption: "修复后，负数数量无法进入流程，订单总额与优惠都由服务端控制。",
            risk: "防御生效：业务不变量 + 可信价格源 + 状态机 + 幂等 + 风控。"
          }
        ]
      }
    },

    "race-condition": {
      id: "race-condition",
      name: "竞态条件",
      en: "Race Condition (TOCTOU)",
      layer: "application",
      category: "interaction-and-business-logic",
      severity: "high",
      summary: "“先检查、后执行”之间存在时间窗口；两个请求同时通过检查，就可能让只够用一次的余额、库存或优惠被使用两次。",
      keywords: ["竞态条件", "TOCTOU", "并发", "幂等", "原子操作", "行锁", "重复提交", "超卖"],
      principle: `很多业务要先读状态，再写状态：检查余额是否足够、库存是否大于 0、优惠券是否未使用。如果读取与更新不是一个原子操作，两个并发请求可能都读到“余额充足”，然后各自写入，造成双花、超卖或重复领券。

这类缺陷很难通过输入过滤解决，因为每个请求单独看都完全合法。常见的修复方式包括数据库条件更新、事务与行锁、唯一约束、幂等键，以及把高并发操作串行化或放入队列。并发问题需要在设计阶段考虑，而不是等压测暴露。`,
      attackSteps: [
        "找出“先检查再更新”的流程：提现、兑换、抢券、库存扣减、点赞计数等。",
        "在授权靶场用同一测试账号并发提交两个请求，观察是否都能成功。",
        "检查数据库是否使用事务、行锁、唯一约束或幂等键，确认是否仍存在时间窗口。",
        "只使用演示余额与演示库存，不向真实系统发送并发请求。",
        "验证修复：原子条件更新、锁、唯一约束、幂等设计，并补充并发测试。"
      ],
      caseStudies: [
        {
          title: "「小岛钱包」同时提现两次（虚构）",
          scene: "演示钱包的提现接口先查询余额，再执行扣款。两个并发请求都读到 100 演示积分并分别扣款，最终余额变成 -100。",
          lesson: "余额检查与扣款必须在同一个原子操作中完成，否则并发请求会同时通过检查。"
        },
        {
          title: "秒杀库存超卖（虚构）",
          scene: "演示商品只剩 1 件库存。两个并发下单请求都读到库存为 1，随后各自扣减，系统最终卖出了 2 件。",
          lesson: "库存扣减应使用带条件的更新或队列串行化，并在数据库层施加约束。"
        }
      ],
      impact: "可能导致重复领取、超卖、超额提现或积分滥用，造成直接经济损失。高并发系统中，如果缺少事务和幂等设计，风险会被放大。",
      defenses: [
        "将检查与更新合并为原子操作，例如带条件的数据库更新。",
        "对关键写操作使用事务、行锁或串行化机制，并控制锁粒度。",
        "在数据库层为优惠券、订单号、库存扣减添加唯一约束与幂等键。",
        "对客户端提交的请求使用幂等键，服务端识别重复请求。",
        "高并发场景使用队列、令牌或分布式锁，并妥善处理失败与重试。",
        "用并发测试覆盖提现、兑换、抢券、下单等场景。"
      ],
      demo: {
        title: "余额只有 100，为什么两次提现都成功了",
        steps: [
          {
            title: "正常提现一次：余额从 100 变 0",
            scene: "浏览器 · 提现页",
            terminal: lines(
              "$ POST /withdraw",
              "> amount = 100",
              "> 账户余额：100（演示）",
              "▶ 校验余额充足",
              "✓ 扣款成功，余额 0"
            ),
            request: lines("POST /withdraw", `{"amount":100}`),
            response: lines("200 OK", `{"ok":true,"balance":0}`),
            highlight: "单次提现时，检查余额与扣款按顺序完成，看起来完全正常。",
            caption: "用户从演示钱包提现 100 积分，账户余额变成 0。",
            risk: "顺序执行时没有问题；风险出现在两个相同请求同时到达时。"
          },
          {
            title: "输入触发：同一时刻提交两个提现请求",
            scene: "网络 · 并发请求",
            terminal: lines(
              "$ 同一时间收到两个提现请求",
              "> 请求 A：读取余额 100",
              "> 请求 B：读取余额 100",
              "▶ 二者都通过了余额检查",
              "! 检查与扣款之间还没有提交"
            ),
            request: lines("POST /withdraw", "amount=100（请求 A 与请求 B 同时到达，模拟）"),
            response: "两个请求都在处理中…",
            highlight: "两个请求都看到了余额尚未变化的状态。",
            caption: "在授权靶场中，同一个测试账号同时发出了两次 100 积分的提现请求。",
            risk: "如果“检查”和“更新”之间没有锁或原子性，这个时间窗口就会被利用。"
          },
          {
            title: "服务端变化：两个处理器都基于旧余额",
            scene: "终端 · 账户服务",
            terminal: lines(
              "$ 请求 A 与 B",
              "▶ 两个处理器都基于旧余额继续",
              "! 没有行锁、条件更新或事务保护",
              "> 各自准备写入扣款结果"
            ),
            request: "账户 demo · 扣款 100（两个并发处理器）",
            response: "写入中…",
            highlight: "服务端同时处理两个请求，没有把读取与扣款变成一个原子动作。",
            caption: "两个处理器都通过了检查，并分别准备扣款。",
            risk: "这是典型的 TOCTOU：检查时是真的，执行时状态已经改变。"
          },
          {
            title: "结果：两次扣款都成功，余额为负",
            scene: "终端 · 账户服务",
            terminal: lines(
              "$ 余额更新",
              "▶ 请求 A：100 → 0",
              "▶ 请求 B：0 → -100",
              "! 两次提现都成功（模拟）",
              "> 账户出现负余额"
            ),
            request: lines("POST /withdraw", "amount=100（请求 A 与请求 B）"),
            response: lines("200 OK × 2", `{"ok":true,"balance":-100}`),
            highlight: "两个请求都按各自读到的旧余额完成了扣款。",
            caption: "演示账户成功提现两次，余额变成了 -100。",
            risk: "真实系统中可能对应重复提现、重复用券、超卖或其他资源滥用。"
          },
          {
            title: "防御对比：原子条件更新 + 幂等键",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的提现",
              "▶ UPDATE accounts SET points = points - 100",
              "> WHERE user_id = 'demo' AND points >= 100",
              "> 第一个请求影响 1 行",
              "> 第二个请求影响 0 行，返回 409",
              "✓ 幂等键阻止重复提交"
            ),
            request: lines("POST /withdraw", `{"amount":100,"idempotency_key":"demo-wd-01"}`),
            response: lines("409 Conflict", `{"ok":false,"message":"请求重复或余额不足"}`),
            highlight: "余额检查与扣款合并在一条条件更新中，只有一个请求能影响数据行。",
            caption: "修复后，第二个并发请求无法再扣款，重复提交也会被幂等键识别。",
            risk: "防御生效：原子条件更新 + 事务/锁 + 幂等键 + 并发测试。"
          }
        ]
      }
    },

    "prototype-pollution": {
      id: "prototype-pollution",
      name: "原型链污染",
      en: "Prototype Pollution",
      layer: "system",
      category: "memory-and-data-trust",
      severity: "high",
      summary: "JavaScript 应用递归合并用户提交的嵌套对象时，__proto__ 等键可能改写所有对象共享的原型，让无关请求继承本不该有的属性。",
      keywords: ["原型链污染", "Prototype Pollution", "JavaScript", "原型", "__proto__", "递归合并", "对象", "配置"],
      principle: `在 JavaScript 中，很多对象通过原型链共享属性与方法。工具函数常通过递归合并来更新配置或默认值。如果合并逻辑没有限制键名，用户提交的对象可能包含 __proto__、constructor 或 prototype 等特殊键，递归写入就会修改共享的原型，而不只是当前对象。

污染本身不总是直接代码执行，但它可能让权限判断、默认配置、模板渲染或请求处理出现意外行为，也能与其他缺陷组合。防御需要在合并前做键名白名单和数据结构约束，优先使用无原型对象、Map 与显式字段映射。`,
      attackSteps: [
        "找出接受嵌套 JSON 并做递归合并的位置：设置更新、规则配置、对象深拷贝、查询参数解析。",
        "在授权靶场中提交结构化的测试对象，观察服务端是否把特殊键当成普通配置项。",
        "用一个无害标记属性验证它是否被带到无关对象上，不修改真实授权字段或运行环境。",
        "只在自己控制的测试进程与测试账号上验证，验证后重启环境清除污染。",
        "验证修复：键名白名单、拒绝 __proto__/constructor/prototype、安全合并与数据 schema 校验。"
      ],
      caseStudies: [
        {
          title: "「拾光」主题配置合并（虚构）",
          scene: "偏好更新接口递归合并用户对象，没有过滤 __proto__。测试环境中一个演示标记属性被写进原型，后续新建的请求对象也继承了它。",
          lesson: "递归合并不可信对象是高危入口。键名白名单比事后删除几个特殊字段更可靠。"
        },
        {
          title: "「云表单」动态字段（虚构）",
          scene: "表单 SDK 把查询参数解析成嵌套对象并合并进默认配置。原型被污染后，组件的默认设置发生了意外变化。",
          lesson: "客户端与服务端都可能遇到原型链污染，数据解析与对象合并需要统一的安全策略。"
        }
      ],
      impact: "可能导致权限判断被绕过、配置被篡改、请求处理异常或服务拒绝服务。其影响范围往往跨越单个请求，因为被改写的是同一进程内共享的原型。",
      defenses: [
        "对用户输入的对象键做白名单校验，拒绝 __proto__、constructor、prototype 等危险键。",
        "使用安全的合并方式，例如无原型对象、显式字段映射或经过审查的安全库。",
        "为 JSON 输入定义 schema，校验字段类型与深度，拒绝多余字段。",
        "不在通用工具中无条件递归合并不可信对象；需要键值容器时优先使用 Map。",
        "对设置、规则、表单等高风险合并入口做代码评审与自动化测试。",
        "升级依赖，关注对象合并、查询解析与模板组件中的原型链污染问题。"
      ],
      demo: {
        title: "一个嵌套对象，如何改写所有请求的原型",
        steps: [
          {
            title: "正常更新：合并主题配置",
            scene: "浏览器 · 偏好设置",
            terminal: lines(
              "$ POST /prefs",
              `> payload = { "theme": "dark", "notify": true }`,
              "▶ 递归合并到默认配置",
              "✓ 当前用户配置已更新"
            ),
            request: lines("POST /prefs", `{"theme":"dark","notify":true}`),
            response: lines("200 OK", `{"ok":true,"theme":"dark"}`),
            highlight: "正常配置字段被合并进当前用户对象，没有触碰共享原型。",
            caption: "用户保存深色主题与通知偏好，服务端合并了这两个字段。",
            risk: "风险取决于合并函数如何处理用户提供的键名。"
          },
          {
            title: "输入触发：payload 中出现 __proto__",
            scene: "浏览器 · 偏好设置",
            terminal: lines(
              "$ 收到偏好更新",
              "> payload 包含嵌套对象",
              "▶ 合并函数开始递归遍历键名",
              "! 键名 __proto__ 没有被过滤"
            ),
            request: lines("POST /prefs", `{"__proto__":{"demoPolluted":true}}`),
            response: "合并中…",
            highlight: "用户提交了一个特殊的嵌套键名，合并器没有先检查字段白名单。",
            caption: "测试者在授权靶场中加入了 __proto__ 键，并给它一个无害的演示标记。",
            risk: "如果递归合并直接遍历并赋值，写入可能落到共享原型上。"
          },
          {
            title: "服务端变化：递归写入落到共享原型",
            scene: "终端 · 配置合并",
            terminal: lines(
              "$ 教学代码（错误示例）",
              "function merge(target, source) { ... }",
              "▶ 合并器递归处理 __proto__ 分支",
              "! 写入目标变成 Object.prototype",
              "> Object.prototype.demoPolluted = true"
            ),
            request: lines("POST /prefs", `{"__proto__":{"demoPolluted":true}}`),
            response: "合并中…",
            highlight: "合并器沿着原型链递归，把用户提供的值写进了所有对象共享的原型。",
            caption: "错误示例代码在合并 __proto__ 时没有检查键名，修改了 Object.prototype。",
            risk: "一旦共享原型被改写，影响就不再局限于这一个用户请求。"
          },
          {
            title: "结果：无关对象继承了演示属性",
            scene: "终端 · 权限判断",
            terminal: lines(
              "$ 新建无关对象",
              `> const user = { role: "member" }`,
              "▶ user.demoPolluted 读取为 true",
              "! 这个对象从未提交过 demoPolluted",
              "> 后续配置或权限判断可能被错误影响（模拟）"
            ),
            request: "GET /account",
            response: lines("200 OK", `{"role":"member","demoPolluted":true}`),
            highlight: "新建的对象也继承了被写入原型的属性，影响跨越了请求边界。",
            caption: "演示用对象本来只包含 role，却也读到了污染的标记属性。",
            risk: "真实环境中，若被污染的属性参与权限、模板或配置判断，可能产生更严重的后果。"
          },
          {
            title: "防御对比：键名白名单 + 无原型对象",
            scene: "终端 · 修复对比",
            terminal: lines(
              "$ 修复后的配置合并",
              "▶ 只允许键：theme、notify",
              "✗ __proto__ 不在白名单，返回 400",
              "✓ 使用无原型对象与显式字段映射"
            ),
            request: lines("POST /prefs", `{"__proto__":{"demoPolluted":true}}`),
            response: lines("400 Bad Request", `{"ok":false,"message":"不支持的配置字段"}`),
            highlight: "特殊键在合并前就被白名单拒绝，共享原型不会被触碰。",
            caption: "修复后，提交 __proto__ 的请求被拒绝，其他对象的原型保持干净。",
            risk: "防御生效：键名白名单 + 数据 schema + 安全合并 + 无原型对象。"
          }
        ]
      }
    }
  };

  /* ------------------------------------------------------------------------
     目录结构：层 → 类 → 漏洞 ID
     漏洞对象的 layer / category 字段与这里的 id 对应。
     ------------------------------------------------------------------------ */
  const layers = [
    {
      id: "application",
      name: "应用层",
      en: "Application Layer",
      icon: "🧩",
      description: "从不可信输入到文件与业务流程，观察数据如何穿过页面、接口、权限与规则边界。",
      categories: [
        {
          id: "injection",
          name: "注入类",
          en: "Injection",
          icon: "💉",
          description: "当数据被当成代码或查询的一部分执行，输入与指令之间的边界就被打破了。",
          vulnerabilities: ["sql-injection", "xss", "command-injection", "ssti", "xxe"]
        },
        {
          id: "access-control",
          name: "访问控制类",
          en: "Access Control",
          icon: "🚪",
          description: "身份已确认，不等于每个资源、每个请求都被正确授权。",
          vulnerabilities: ["broken-access-control", "csrf", "ssrf"]
        },
        {
          id: "file-handling",
          name: "文件处理类",
          en: "File Handling",
          icon: "📁",
          description: "从路径、文件名到上传内容，文件边界一旦失守，数据就可能变成代码或被带出预期目录。",
          vulnerabilities: ["path-traversal", "file-upload"]
        },
        {
          id: "interaction-and-business-logic",
          name: "交互与业务逻辑",
          en: "Interaction & Business Logic",
          icon: "🎯",
          description: "按钮背后的意图、流程里的规则与并发下的事务，都可能被错误假设击穿。",
          vulnerabilities: ["clickjacking", "business-logic", "race-condition"]
        }
      ]
    },
    {
      id: "system",
      name: "系统与组件层",
      en: "System & Components",
      icon: "⚙️",
      description: "进入内存、对象与依赖的深处，理解低层缺陷如何变成进程级风险。",
      categories: [
        {
          id: "memory-and-data-trust",
          name: "内存与数据信任",
          en: "Memory & Data Trust",
          icon: "🧠",
          description: "当程序过度相信长度、类型、序列化内容与对象合并规则，内存与对象就可能被改写。",
          vulnerabilities: ["buffer-overflow", "insecure-deserialization", "prototype-pollution"]
        }
      ]
    },
    {
      id: "network",
      name: "网络与传输层",
      en: "Network & Transport",
      icon: "🌐",
      description: "沿着数据包和连接追踪，看看通信链路与可用性如何被影响。",
      categories: [
        {
          id: "communication-and-availability",
          name: "通信与可用性",
          en: "Communication & Availability",
          icon: "📡",
          description: "数据在到达服务之前要经过不可信的网络；服务也可能被海量流量压垮。",
          vulnerabilities: ["mitm", "ddos"]
        }
      ]
    },
    {
      id: "modern",
      name: "现代架构与供应链",
      en: "Modern Architecture & Supply Chain",
      icon: "🏗️",
      description: "从代码仓库到运行配置，再到加密与身份，审视现代系统的整条信任链。",
      categories: [
        {
          id: "supply-chain-and-configuration",
          name: "供应链与配置",
          en: "Supply Chain & Configuration",
          icon: "📦",
          description: "系统的边界早已延伸到依赖、构建流水线与生产配置之中。",
          vulnerabilities: ["supply-chain", "security-misconfiguration"]
        },
        {
          id: "cryptography-and-identity",
          name: "加密与身份",
          en: "Cryptography & Identity",
          icon: "🔐",
          description: "加密保护数据的机密性，可靠的身份机制决定谁可以进入系统。",
          vulnerabilities: ["cryptographic-failures", "authentication-failures", "improper-exception-handling"]
        }
      ]
    }
  ];

  /* 把漏洞 ID 解析为完整对象，得到最终的三级嵌套结构。 */
  const seen = new Set();
  layers.forEach((layer) => {
    layer.categories.forEach((category) => {
      category.vulnerabilities = category.vulnerabilities.map((id) => {
        const vuln = vulnerabilityBank[id];
        if (!vuln) {
          throw new Error("数据缺少漏洞对象：" + id);
        }
        if (seen.has(id)) {
          throw new Error("数据存在重复漏洞 ID：" + id);
        }
        seen.add(id);
        return vuln;
      });
    });
  });
  const orphanIds = Object.keys(vulnerabilityBank).filter((id) => !seen.has(id));
  if (orphanIds.length) {
    throw new Error("以下漏洞没有挂到目录中：" + orphanIds.join(", "));
  }

  window.HANDBOOK_DATA = {
    meta: {
      title: "网络安全漏洞学习手册",
      shortTitle: "漏洞手册",
      subtitle: "把漏洞原理，拆成看得见的分步演示。",
      version: "1.1.0",
      safety:
        "本手册仅用于授权教学。所有域名、账号、案例与数据均为虚构，演示均为模拟过程，不包含可针对真实目标使用的攻击工具或实施步骤。"
    },
    layers
  };
})();
