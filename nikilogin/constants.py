"""Passport API 常量,与 NIKIUID 插件 utils/constants.py 保持一致。"""

# MYL API (数据获取在插件侧完成, 服务只做登录)
CLIENT_ID = 1106

# Passport API (登录)
PASSPORT_API_BASE = "https://passport.papegames.com"
PASSPORT_APP_ID = 1010013
PASSPORT_APP_KEY = "NsalbZh76U8VGJp1"
PASSPORT_AES_KEY = "ZTM7fu0xYnzkE5Km"  # AES encryption key used by the web login flow

# 登录成功回传凭证的 area_id(与插件 passport_login 返回值一致)
AREA_ID = 1
