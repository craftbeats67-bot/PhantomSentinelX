package com.phantom.sentinelx.data

import androidx.room.Dao
import androidx.room.Database
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.RoomDatabase
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface EventDao {
    @Insert
    suspend fun insert(e: SecurityEvent): Long

    @Query("SELECT * FROM events ORDER BY ts DESC LIMIT :limit")
    fun observeRecent(limit: Int): Flow<List<SecurityEvent>>

    @Query("SELECT * FROM events ORDER BY ts DESC LIMIT :limit")
    suspend fun recent(limit: Int): List<SecurityEvent>

    @Query("SELECT * FROM events WHERE ts >= :since ORDER BY ts ASC")
    suspend fun since(since: Long): List<SecurityEvent>

    @Query("SELECT COUNT(*) FROM events WHERE ts >= :since AND severity >= :minSeverity")
    suspend fun countSince(since: Long, minSeverity: Int): Int

    @Query("SELECT COUNT(*) FROM events WHERE ts >= :since AND type = :type AND title = :title AND IFNULL(pkg,'') = :pkg")
    suspend fun countSame(since: Long, type: String, title: String, pkg: String): Int

    @Query("SELECT COUNT(*) FROM events")
    fun observeCount(): Flow<Int>

    @Query("DELETE FROM events WHERE ts < :before")
    suspend fun deleteBefore(before: Long): Int

    @Query("DELETE FROM events")
    suspend fun clear()
}

@Dao
interface DnsDao {
    @Insert
    suspend fun insert(r: DnsRecord): Long

    @Query("SELECT * FROM dns_log ORDER BY ts DESC LIMIT :limit")
    fun observeRecent(limit: Int): Flow<List<DnsRecord>>

    @Query("SELECT * FROM dns_log ORDER BY ts DESC LIMIT :limit")
    suspend fun recent(limit: Int): List<DnsRecord>

    @Query("SELECT * FROM dns_log WHERE ts >= :since ORDER BY ts ASC")
    suspend fun since(since: Long): List<DnsRecord>

    @Query("SELECT COUNT(*) FROM dns_log")
    suspend fun count(): Int

    @Query("SELECT COUNT(*) FROM dns_log WHERE blocked = 1")
    suspend fun countBlocked(): Int

    @Query("DELETE FROM dns_log WHERE ts < :before")
    suspend fun deleteBefore(before: Long): Int

    @Query("DELETE FROM dns_log")
    suspend fun clear()
}

@Dao
interface IpDao {
    @Query("SELECT * FROM ip_records WHERE ip = :ip LIMIT 1")
    suspend fun get(ip: String): IpRecord?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(r: IpRecord): Long

    @Update
    suspend fun update(r: IpRecord)

    @Query("SELECT * FROM ip_records ORDER BY lastSeen DESC LIMIT :limit")
    fun observeRecent(limit: Int): Flow<List<IpRecord>>

    @Query("SELECT * FROM ip_records ORDER BY lastSeen DESC LIMIT :limit")
    suspend fun recent(limit: Int): List<IpRecord>

    @Query("SELECT COUNT(*) FROM ip_records")
    suspend fun count(): Int

    @Query("DELETE FROM ip_records WHERE lastSeen < :before")
    suspend fun deleteBefore(before: Long): Int

    @Query("DELETE FROM ip_records")
    suspend fun clear()
}

@Dao
interface FileDao {
    @Insert
    suspend fun insert(r: FileReport): Long

    @Query("SELECT * FROM file_reports ORDER BY ts DESC LIMIT :limit")
    fun observeRecent(limit: Int): Flow<List<FileReport>>

    @Query("SELECT * FROM file_reports ORDER BY ts DESC LIMIT :limit")
    suspend fun recent(limit: Int): List<FileReport>

    @Query("SELECT COUNT(*) FROM file_reports")
    fun observeCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM file_reports")
    suspend fun count(): Int

    @Query("DELETE FROM file_reports")
    suspend fun clear()
}

@Dao
interface BlockDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(items: List<BlockEntry>)

    @Query("DELETE FROM blocklist WHERE source = :source")
    suspend fun deleteBySource(source: String)

    @Query("DELETE FROM blocklist WHERE value = :value AND type = :type AND source = 'user'")
    suspend fun deleteUser(value: String, type: String)

    @Query("SELECT * FROM blocklist WHERE type = :type")
    suspend fun allOfType(type: String): List<BlockEntry>

    @Query("SELECT * FROM blocklist WHERE source = 'user' ORDER BY addedTs DESC")
    fun observeUser(): Flow<List<BlockEntry>>

    @Query("SELECT COUNT(*) FROM blocklist WHERE value = :value AND type = :type")
    suspend fun exists(value: String, type: String): Int

    @Query("SELECT source FROM blocklist WHERE value = :value AND type = :type LIMIT 1")
    suspend fun sourceOf(value: String, type: String): String?

    @Query("SELECT COUNT(*) FROM blocklist WHERE source = :source")
    suspend fun countSource(source: String): Int

    @Query("SELECT COUNT(*) FROM blocklist")
    fun observeCount(): Flow<Int>
}

@Database(
    entities = [
        SecurityEvent::class, DnsRecord::class, IpRecord::class,
        FileReport::class, BlockEntry::class
    ],
    version = 1,
    exportSchema = false
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun events(): EventDao
    abstract fun dns(): DnsDao
    abstract fun ips(): IpDao
    abstract fun files(): FileDao
    abstract fun blocks(): BlockDao
}
