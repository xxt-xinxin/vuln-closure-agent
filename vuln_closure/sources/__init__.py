"""数据源抽象与实现。"""
from .base import DataSource, FetchResult
from .fixture import FixtureDataSource
from .octobus import OctoBusDataSource

__all__ = ["DataSource", "FetchResult", "FixtureDataSource", "OctoBusDataSource"]
