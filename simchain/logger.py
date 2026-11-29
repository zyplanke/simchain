"""全局日志配置。"""

import logging

# 全局日志配置：输出时间与消息，级别为 DEBUG
logging.basicConfig(level=logging.DEBUG, format="%(asctime)s - %(message)s")

logger: logging.Logger = logging.getLogger(__name__)
