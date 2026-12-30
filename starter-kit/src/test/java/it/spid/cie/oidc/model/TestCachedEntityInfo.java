package it.spid.cie.oidc.model;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.TimeZone;

import org.junit.Test;
import org.mockito.Mockito;

public class TestCachedEntityInfo {

	@Test
	public void testCachedEntityInfoClass() {
		CachedEntityInfo model = Mockito.spy(new CachedEntityInfo());

		model.getStorageId();
		model.getCreateDate();
		model.getModifiedDate();

		model.getExpiresOn();
		model.getIssuedAt();
		model.getIssuer();
		model.getJwt();
		model.getStatement();
		model.getSubject();
		model.isExpired();

		LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);

		model.setStorageId("0");
		model.setCreateDate(now);
		model.setModifiedDate(now);

		model.setExpiresOn(now.minusSeconds(1));
		model.setIssuedAt(now);
		model.setIssuer("testIssuer");
		model.setJwt("testJwt");
		model.setStatement("testStatement");
		model.setSubject("testSubject");

		assertEquals("0", model.getStorageId());
		assertEquals(now, model.getCreateDate());
		assertEquals(now, model.getModifiedDate());
		assertTrue(model.isExpired());
	}

	@Test
	public void testCachedEntityInfo2() {
		LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC).minusSeconds(1);

		CachedEntityInfo model = CachedEntityInfo.of(
			"testIss", "testSub", now, now, "testStatement", "testJwt");

		assertNull(model.getStorageId());
		assertTrue(model.isExpired());
	}

	@Test
	public void testIsExpiredInOtherTimeZones() {
		TimeZone defaultZone = TimeZone.getDefault();

		try {
			for (String zone : new String[] {"GMT+2", "UTC", "GMT-2"}) {
				TimeZone.setDefault(TimeZone.getTimeZone(zone));

				// Expirations are built from epoch seconds as UTC

				LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);

				assertFalse(
					zone, new CachedEntityInfo().setExpiresOn(now.plusMinutes(5)).isExpired());
				assertTrue(
					zone, new CachedEntityInfo().setExpiresOn(now.minusMinutes(5)).isExpired());
			}
		}
		finally {
			TimeZone.setDefault(defaultZone);
		}
	}

}
